// SPDX-License-Identifier: Apache-2.0

//! What a revision stated makes the build script of atomos-version say
//! (decision 0068): the statement read both or neither, the toolchain
//! beside it (Q-328, roadmap M2.7), and the six lines it says to Cargo --
//! one line each, nothing in them but what was stated.

use atomos_revision::{BuiltFrom, Error, Statement, stated};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

/// A commit's name.
const NAME: &str = "7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf";

/// A toolchain as `rustc -vV` names it.
const TOOLCHAIN: &str = "1.101.0 0123456789abcdef0123456789abcdef01234567";

/// The time it was committed, as `ci/revision.py` states it.
const TIME: &str = "2026-12-13T08:15:42Z";

/// What a commit and its date state, and nothing else.
fn revision<'a>(commit: Option<&'a str>, date: Option<&'a str>) -> Statement<'a> {
    Statement {
        commit,
        date,
        ..Statement::default()
    }
}

/// Verifies: decision 0068 as amended 2026-12-27 -- the line says the
/// commit and its time, whole, and its day is compiled in beside it.
/// Technique: partition (a revision stated whole). Oracle: specification.
#[test]
fn a_revision_stated_whole_is_said_whole() {
    let stated = stated(revision(Some(NAME), Some(TIME))).expect("a revision");
    let built_from = &stated.built_from;
    assert_eq!(built_from.to_string(), format!("{NAME} {TIME}"));
    assert_eq!(
        built_from.commit().map(ToString::to_string),
        Some(NAME.to_owned())
    );
    assert_eq!(
        built_from.date().map(ToString::to_string),
        Some(TIME.to_owned())
    );
    assert_eq!(
        built_from.date().map(atomos_revision::Date::day),
        Some("2026-12-13")
    );
    assert_eq!(stated.toolchain, None);
    assert_eq!(
        stated.directives("0.1.0"),
        [
            format!("cargo:rustc-env=ATOMOS_VERSION_STATED=0.1.0 ({NAME} {TIME})"),
            format!("cargo:rustc-env=ATOMOS_VERSION_COMMIT={NAME}"),
            "cargo:rustc-env=ATOMOS_VERSION_DAY=2026-12-13".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_TOOLCHAIN_RELEASE=".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_TOOLCHAIN_COMMIT=".to_owned(),
            format!("cargo:rustc-env=ATOMOS_VERSION_COMMITTED={TIME}"),
        ]
    );
}

#[test]
fn a_dirty_tree_is_said_with_its_commit() {
    let dirty = format!("{NAME}-dirty");
    let stated = stated(revision(Some(&dirty), Some(TIME))).expect("a revision");
    let built_from = &stated.built_from;
    assert!(
        built_from
            .commit()
            .is_some_and(atomos_revision::Commit::dirty)
    );
    assert_eq!(built_from.to_string(), format!("{dirty} {TIME}"));
    assert_eq!(
        stated.directives("0.1.0")[1],
        format!("cargo:rustc-env=ATOMOS_VERSION_COMMIT={dirty}")
    );
}

/// Verifies: REQ-BUILD-707. Technique: equivalence partitioning over what
/// is stated beside the compiler -- a dirty revision, nothing. Oracle:
/// Q-328 and decision 0068 -- the compiler is a fact of its own, said to
/// Cargo in two lines of its own beside the revision's four, and in no
/// program's `--version`.
#[test]
fn the_toolchain_is_said_beside_the_revision_and_not_in_its_line() {
    let dirty = format!("{NAME}-dirty");
    let stated = stated(Statement {
        commit: Some(&dirty),
        date: Some(TIME),
        toolchain: Some(TOOLCHAIN),
    })
    .expect("a revision and a toolchain");
    let toolchain = stated.toolchain.as_ref().expect("a toolchain");
    assert_eq!(
        (toolchain.release(), toolchain.commit()),
        ("1.101.0", "0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(toolchain.to_string(), TOOLCHAIN);
    assert_eq!(
        stated.directives("0.1.0"),
        [
            format!("cargo:rustc-env=ATOMOS_VERSION_STATED=0.1.0 ({dirty} {TIME})"),
            format!("cargo:rustc-env=ATOMOS_VERSION_COMMIT={dirty}"),
            "cargo:rustc-env=ATOMOS_VERSION_DAY=2026-12-13".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_TOOLCHAIN_RELEASE=1.101.0".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_TOOLCHAIN_COMMIT=0123456789abcdef0123456789abcdef01234567"
                .to_owned(),
            format!("cargo:rustc-env=ATOMOS_VERSION_COMMITTED={TIME}"),
        ]
    );
    // A toolchain is a fact of its own: stated where no revision is.
    let alone = stated_toolchain_alone();
    assert_eq!(alone.built_from, BuiltFrom::Unknown);
    assert!(alone.toolchain.is_some());
}

/// A toolchain stated, and nothing else.
fn stated_toolchain_alone() -> atomos_revision::Stated {
    stated(Statement {
        toolchain: Some(TOOLCHAIN),
        ..Statement::default()
    })
    .expect("a toolchain alone")
}

/// Verifies: REQ-BUILD-707. Technique: boundary value analysis over the
/// form of a stated compiler -- empty, a release alone, a short or long
/// release, a pre-release, a part empty, two spaces, a commit that is not
/// forty lower-case hexadecimal digits, a digit that is not ASCII.
/// Oracle: `atomos-revision`'s form, `rustc -vV`'s stable release and its
/// forty-digit commit -- every other form refused.
#[test]
fn a_toolchain_is_a_stable_release_and_its_compiler_s_commit() {
    for written in [
        "",
        "1.101.0",
        "1.101.0 ",
        "1.101 0123456789abcdef0123456789abcdef01234567",
        "1.101.0.1 0123456789abcdef0123456789abcdef01234567",
        "1.102.0-beta.1 0123456789abcdef0123456789abcdef01234567",
        "1.103.0-nightly 0123456789abcdef0123456789abcdef01234567",
        "1..0 0123456789abcdef0123456789abcdef01234567",
        "1.101.0 unknown",
        "1.101.0  0123456789abcdef0123456789abcdef01234567",
        "1.101.0 0123456789ABCDEF0123456789abcdef01234567",
        "\u{661}.101.0 0123456789abcdef0123456789abcdef01234567",
    ] {
        assert_eq!(
            stated(Statement {
                toolchain: Some(written),
                ..Statement::default()
            }),
            Err(Error::Toolchain(written.to_owned())),
            "{written:?}"
        );
    }
    assert_eq!(
        Error::Toolchain("1.101.0".to_owned()).to_string(),
        "\"1.101.0\" is no toolchain: a stable Rust release, `1.101.0`, a space, and the \
         compiler's commit, forty hexadecimal digits in lower case, as `rustc -vV` says them"
    );
}

#[test]
fn nothing_stated_is_unknown_and_the_version_is_said_all_the_same() {
    let stated = stated(Statement::default()).expect("nothing stated");
    let built_from = &stated.built_from;
    assert_eq!(built_from, &BuiltFrom::Unknown);
    assert_eq!(built_from.commit(), None);
    assert_eq!(built_from.date(), None);
    assert_eq!(
        stated.directives("0.1.0"),
        [
            "cargo:rustc-env=ATOMOS_VERSION_STATED=0.1.0 (unknown)".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_COMMIT=".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_DAY=".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_TOOLCHAIN_RELEASE=".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_TOOLCHAIN_COMMIT=".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_COMMITTED=".to_owned(),
        ]
    );
}

#[test]
fn half_a_revision_or_one_written_otherwise_is_refused() {
    assert_eq!(stated(revision(Some(NAME), None)), Err(Error::Half));
    assert_eq!(stated(revision(None, Some(TIME))), Err(Error::Half));
    assert_eq!(
        Error::Half.to_string(),
        "ATOMOS_COMMIT and ATOMOS_COMMIT_DATE state a revision together: one is set without the \
         other"
    );
    let refused = stated(revision(Some("HEAD"), Some(TIME))).expect_err("no commit");
    assert_eq!(refused, Error::Commit("HEAD".to_owned()));
    assert_eq!(
        refused.to_string(),
        "\"HEAD\" is no commit's name: forty hexadecimal digits in lower case, and `-dirty` \
         after them where the tree was not the commit"
    );
    let refused = stated(revision(Some(NAME), Some("13.12.2026"))).expect_err("no date");
    assert_eq!(refused, Error::Date("13.12.2026".to_owned()));
    assert_eq!(
        refused.to_string(),
        "\"13.12.2026\" is no commit's time: YYYY-MM-DDTHH:MM:SSZ, at UTC to the second (RFC \
         3339)"
    );
    // The commit's day alone is not its time.
    assert_eq!(
        stated(revision(Some(NAME), Some("2026-12-13"))),
        Err(Error::Date("2026-12-13".to_owned()))
    );
    // The commit is read first: both wrong, the commit is said.
    assert_eq!(
        stated(revision(Some("x"), Some("y"))),
        Err(Error::Commit("x".to_owned()))
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn whatever_is_stated_every_line_said_is_one_line_of_what_was_stated(
        commit in proptest::option::of(any::<String>()),
        date in proptest::option::of(any::<String>()),
        toolchain in proptest::option::of(any::<String>()),
        version in "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}",
    ) {
        let statement = Statement {
            commit: commit.as_deref(),
            date: date.as_deref(),
            toolchain: toolchain.as_deref(),
        };
        match stated(statement) {
            Ok(stated) => {
                let lines = stated.directives(&version);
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
                let committed = date.clone().unwrap_or_default();
                prop_assert_eq!(
                    &lines[5],
                    &format!("cargo:rustc-env=ATOMOS_VERSION_COMMITTED={committed}")
                );
                prop_assert!(
                    inside.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"- :".contains(&byte)),
                    "{inside:?}"
                );
            }
            Err(Error::Half) => prop_assert!(commit.is_some() != date.is_some()),
            Err(Error::Commit(written)) => prop_assert_eq!(Some(written), commit),
            Err(Error::Date(written)) => prop_assert_eq!(Some(written), date),
            Err(Error::Toolchain(written)) => prop_assert_eq!(Some(written), toolchain),
        }
    }

    /// Verifies: decision 0068 as amended 2026-12-27. Technique: property
    /// over every commit and every time of the form. Oracle: relation --
    /// the time is taken as written, and the line says it whole.
    #[test]
    fn every_commit_and_date_of_the_form_is_taken_as_written(
        name in "[0-9a-f]{40}",
        dirty in any::<bool>(),
        date in "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
    ) {
        let commit = if dirty { format!("{name}-dirty") } else { name };
        let built_from = stated(revision(Some(&commit), Some(&date)));
        prop_assert_eq!(
            built_from.as_ref().map(|stated| stated.built_from.to_string()),
            Ok(format!("{commit} {date}"))
        );
        prop_assert_eq!(
            built_from.map(|stated| stated.built_from.date().map(ToString::to_string)),
            Ok(Some(date))
        );
    }
}
