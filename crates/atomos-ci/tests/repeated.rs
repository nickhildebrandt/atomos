// SPDX-License-Identifier: Apache-2.0

//! `effect/repeated` (`atomos_ci::release::repeated`) on workspaces of the
//! tests' own: the release set built by the one entry twice, the second in
//! a checkout of its own in the changed surroundings, compared byte for
//! byte, and each program that answers asked its version. A binary of its
//! own, as the job is a process of its own: the job changes the process's
//! mask for the second build, which no test of this binary depends on.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use atomos_ci::release::build::{Homes, rebuilt_target};
use atomos_ci::release::compare::Disagreement;
use atomos_ci::release::programs::PLACES;
use atomos_ci::release::repeated::{self, Asked, Error, LISTS, Repeated, UNASKED};
use atomos_ci::release::set::{Kind, Program};
use atomos_output::Output;
use atomos_testkit::read_only::ReadOnly;

/// The paths a release writes for the machine's, the driver's own.
const NEUTRAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/release-paths");

/// The revision the tests' workspaces state.
const COMMIT: &str = "0123456789ab";
/// The day of it.
const DAY: &str = "2026-12-27";

/// The list of the programs not asked their version that names none.
const NONE_UNASKED: &str = "# kind: data\n# columns:\tprogram\twhy\n";

/// A workspace of the test's own at `root`, of version 0.1.0: one program,
/// `stand-in`, whose source is `main`, the lock, the neutral paths, the
/// list of the programs not asked their version, `unasked`, and a release
/// profile that keeps the paths it was built at.
fn release_workspace(root: &Path, main: &str, unasked: &str) {
    let directory = root.join("crates/stand-in");
    std::fs::create_dir_all(directory.join("src")).expect("its directory");
    std::fs::write(
        directory.join("Cargo.toml"),
        "[package]\nname = \"stand-in\"\nversion.workspace = true\nedition = \"2024\"\n",
    )
    .expect("the package");
    std::fs::write(directory.join("src/main.rs"), main).expect("its source");
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/stand-in\"]\nresolver = \"3\"\n\n\
         [workspace.package]\nversion = \"0.1.0\"\n\n\
         [profile.release]\ndebug = \"line-tables-only\"\nstrip = \"none\"\n",
    )
    .expect("the workspace");
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"stand-in\"\nversion = \"0.1.0\"\n",
    )
    .expect("the lock");
    let places = root.join(PLACES);
    std::fs::create_dir_all(places.parent().expect("a directory")).expect("its data");
    std::fs::copy(NEUTRAL, places).expect("the neutral paths");
    let list = root.join(UNASKED);
    std::fs::create_dir_all(list.parent().expect("a directory")).expect("ci/");
    std::fs::write(list, unasked).expect("the programs not asked");
}

/// A stand-in's source: `--version` answered by `version`, and `body` run
/// otherwise.
fn source(version: &str, body: &str) -> String {
    format!(
        "fn main() {{\n    if std::env::args().nth(1).as_deref() == Some(\"--version\") {{\n        \
         println!(\"{{}}\", {version});\n        return;\n    }}\n    {body}\n}}\n"
    )
}

/// The line decision 0068 has a program say, of the revision stated.
const SAID: &str = "concat!(\"stand-in \", env!(\"CARGO_PKG_VERSION\"), \" (\", \
                    env!(\"ATOMOS_COMMIT\"), \" \", env!(\"ATOMOS_COMMIT_DATE\"), \")\")";

/// The tree at `from` copied to `to`, a stand-in for `ci/revision.py`'s
/// witness: the same files, in a checkout of its own.
fn witnessed_by_copy(from: &Path, to: &Path) -> Result<(), Error> {
    let unmade = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Unmade { path, source }
    };
    std::fs::create_dir_all(to).map_err(unmade(to))?;
    for entry in std::fs::read_dir(from).map_err(unmade(from))? {
        let entry = entry.map_err(unmade(from))?;
        let into = to.join(entry.file_name());
        if entry.file_type().map_err(unmade(&entry.path()))?.is_dir() {
            witnessed_by_copy(&entry.path(), &into)?;
        } else {
            std::fs::copy(entry.path(), &into).map_err(unmade(&into))?;
        }
    }
    Ok(())
}

/// Makes the second checkout of the revision of the first path at the
/// second.
type Witness = dyn Fn(&Path, &Path) -> Result<(), Error>;

/// The job on the workspace a source of `main` makes, in a directory of
/// the test's own, its second checkout made by `witness`; the stand-in a
/// program beside the command line, and no program left unasked.
fn job(main: &str, witness: &Witness) -> (tempfile::TempDir, Result<Repeated, Error>) {
    job_of(main, witness, Some(NONE_UNASKED))
}

/// The job as [`job`] runs it, with the list of the programs not asked
/// `unasked`, or none.
fn job_of(
    main: &str,
    witness: &Witness,
    unasked: Option<&str>,
) -> (tempfile::TempDir, Result<Repeated, Error>) {
    job_in(main, witness, unasked, &|_| {})
}

/// The job as [`job_of`] runs it, `prepare` given the test's directory
/// before it starts: the job's own directory is its `run/repeated`.
fn job_in(
    main: &str,
    witness: &Witness,
    unasked: Option<&str>,
    prepare: &dyn Fn(&Path),
) -> (tempfile::TempDir, Result<Repeated, Error>) {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    prepare(scratch.path());
    let root = scratch.path().join("checkout");
    let first = scratch.path().join("target");
    let work = scratch.path().join("run/repeated");
    release_workspace(&root, main, unasked.unwrap_or_default());
    if unasked.is_none() {
        std::fs::remove_file(root.join(UNASKED)).expect("no list");
    }
    let homes = Homes::from_environment();
    let chosen = |_: &Path| {
        Ok(vec![Program {
            package: "stand-in".to_owned(),
            manifest: "crates/stand-in/Cargo.toml".to_owned(),
            program: "stand-in".to_owned(),
            kind: Kind::Beside,
            profile: "release".to_owned(),
            schema: false,
            directory: None,
        }])
    };
    let stated = |_: &Path| {
        Ok(vec![
            ("ATOMOS_COMMIT".to_owned(), COMMIT.to_owned()),
            ("ATOMOS_COMMIT_DATE".to_owned(), DAY.to_owned()),
        ])
    };
    let asked = Asked {
        root: &root,
        first: &first,
        work: &work,
        cores: 2,
        homes: &homes,
        witness,
        chosen: &chosen,
        stated: &stated,
    };
    // What it is asked says its places and cores, and leaves out the three
    // ways, which are code.
    let shown = format!("{asked:?}");
    assert!(
        shown.starts_with("Asked { root: ")
            && shown.contains("cores: 2")
            && shown.ends_with(", .. }"),
        "{shown}"
    );
    let repeated = repeated::repeated(&asked, &Output::new(false));
    (scratch, repeated)
}

/// Requirement: a program built twice from the same revision, the second
/// in a checkout of its own under another path, mask, home, user and
/// number of jobs, is the same bytes, and says the workspace's version and
/// the revision; the two lists are kept in the job's directory. Technique:
/// scenario on a workspace of the test's own -- the program prints the
/// path of its source, which the release's arguments write as the neutral
/// one. Oracle: the lists, compared by the release's comparison; the
/// line of decision 0068.
#[test]
fn a_program_built_twice_is_the_same_bytes_and_says_its_revision() {
    let (scratch, repeated) = job(
        &source(SAID, "println!(\"{}\", file!());"),
        &witnessed_by_copy,
    );
    let repeated = repeated.expect("built twice");
    assert!(repeated.holds(), "{repeated:?}");
    assert_eq!(repeated.differing, []);
    assert_eq!(repeated.misnamed, []);
    assert_eq!(repeated.asked, 1);
    assert_eq!(repeated.expected, format!("0.1.0 ({COMMIT} {DAY})"));
    assert_eq!(repeated.lists[0], repeated.lists[1]);
    let list = String::from_utf8(repeated.lists[0].clone()).expect("text");
    assert!(list.ends_with("  stand-in\n"), "{list}");
    // The second build agreed, and is not kept.
    let work = scratch.path().join("run/repeated");
    assert!(!work.join("elsewhere/atomos-rebuilt").exists());
    assert!(!rebuilt_target(&work).exists());
    for (name, kept) in LISTS.iter().zip(&repeated.lists) {
        assert_eq!(
            &std::fs::read(scratch.path().join("run/repeated").join(name)).expect("kept"),
            kept,
            "{name}"
        );
    }
}

/// Requirement: a program that takes in the surroundings of its build --
/// here the user's name -- is not repeated, and is named with both its
/// digests; a program that says another line than its revision's is
/// named with what it said. Technique: breakers. Oracle: the comparison's
/// difference; the line it said.
#[test]
fn a_program_that_takes_in_its_surroundings_or_misnames_itself_is_named() {
    let (scratch, repeated) = job(
        &source(SAID, "println!(\"{:?}\", option_env!(\"USER\"));"),
        &witnessed_by_copy,
    );
    let repeated = repeated.expect("built twice");
    // The builds differ: the second is kept beside the lists, for
    // diffoscope.
    let work = scratch.path().join("run/repeated");
    assert!(work.join("elsewhere/atomos-rebuilt/Cargo.toml").is_file());
    assert!(rebuilt_target(&work).join("release/stand-in").is_file());
    assert!(!repeated.holds());
    assert!(
        matches!(&repeated.compared, Err(Disagreement::Differs { name, .. }) if name == "stand-in"),
        "{:?}",
        repeated.compared
    );
    assert_eq!(repeated.differing.len(), 1);
    assert_eq!(repeated.differing[0].0, "stand-in");
    assert_ne!(repeated.differing[0].1, repeated.differing[0].2);

    let (_scratch, repeated) = job(
        &source("\"stand-in 0.1.0 (unknown)\"", ""),
        &witnessed_by_copy,
    );
    let repeated = repeated.expect("built twice");
    assert!(repeated.compared.is_ok(), "{:?}", repeated.compared);
    assert_eq!(
        repeated.misnamed,
        [("stand-in".to_owned(), "stand-in 0.1.0 (unknown)".to_owned())]
    );
    assert!(!repeated.holds());
}

/// Requirement: where no second checkout can be made, or a build fails,
/// the job says so and builds nothing more. Technique: breakers. Oracle:
/// the error.
#[test]
fn a_build_that_cannot_be_made_is_said() {
    let (_scratch, repeated) = job("fn main() { broken }\n", &witnessed_by_copy);
    assert!(
        matches!(repeated, Err(Error::Built { which: "first", .. })),
        "{repeated:?}"
    );

    let unwitnessed = |_: &Path, _: &Path| {
        Err(Error::Unwitnessed {
            said: "not the same revision".to_owned(),
        })
    };
    let (_scratch, repeated) = job(&source(SAID, ""), &unwitnessed);
    assert!(
        matches!(&repeated, Err(Error::Unwitnessed { said }) if said == "not the same revision"),
        "{repeated:?}"
    );

    // The second checkout made, but its source broken: the second build
    // fails.
    let broken = |from: &Path, to: &Path| {
        witnessed_by_copy(from, to)?;
        let main = to.join("crates/stand-in/src/main.rs");
        std::fs::write(&main, "fn main() { broken }\n")
            .map_err(|source| Error::Unmade { path: main, source })
    };
    let (_scratch, repeated) = job(&source(SAID, ""), &broken);
    assert!(
        matches!(
            repeated,
            Err(Error::Built {
                which: "second",
                ..
            })
        ),
        "{repeated:?}"
    );

    // The job's directory cannot hold the second build's home.
    let occupied = |scratch: &Path| {
        let home = scratch.join("run/repeated/home");
        std::fs::create_dir_all(home.parent().expect("a directory")).expect("made");
        std::fs::write(home, "a file where the home goes").expect("written");
    };
    let (_scratch, repeated) = job_in(
        &source(SAID, ""),
        &witnessed_by_copy,
        Some(NONE_UNASKED),
        &occupied,
    );
    assert!(
        matches!(&repeated, Err(Error::Unmade { path, .. }) if path.ends_with("run/repeated/home")),
        "{repeated:?}"
    );
}

/// Requirement: the second checkout of builds that agree is taken away,
/// and one that cannot be fails the job, naming it. Technique: breaker --
/// a directory of the checkout its owner may not write, which a process
/// not the machine's root cannot empty. Oracle: the error.
#[test]
fn a_second_checkout_that_cannot_be_taken_away_is_said() {
    let closed = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&closed);
    let held = move |from: &Path, to: &Path| {
        witnessed_by_copy(from, to)?;
        let held = to.join("held");
        let unmade = |source| Error::Unmade {
            path: held.clone(),
            source,
        };
        std::fs::create_dir_all(&held).map_err(unmade)?;
        std::fs::write(held.join("kept"), "kept").map_err(unmade)?;
        *kept.borrow_mut() = Some(ReadOnly::of([held.clone()]).map_err(unmade)?);
        Ok(())
    };
    let (scratch, repeated) = job(&source(SAID, ""), &held);
    let checkout = scratch.path().join("run/repeated/elsewhere/atomos-rebuilt");
    // Writable again, for the directory to go.
    drop(closed.take());
    assert!(
        matches!(&repeated, Err(Error::Unremoved { path, .. }) if *path == checkout),
        "{repeated:?}"
    );
}

/// Requirement: the programs the list of the programs not asked names
/// are not asked their version; a program it names that the release does
/// not ship fails the job before the second build, and a list that is not
/// there, or holds a line that is no program and why, before anything is
/// built. (That the Desktop's programs are asked is held by the job's
/// unit tests: a Desktop program in a set needs the tool that lays the
/// Desktop's tree.) Technique: decision table over the list. Oracle: the
/// list's rule.
#[test]
fn the_list_of_the_programs_not_asked_leaves_out_only_what_ships() {
    let misnaming = source("\"stand-in 0.1.0 (unknown)\"", "");
    let listed = format!("{NONE_UNASKED}stand-in\tit takes no arguments of ours\n");
    let (_scratch, repeated) = job_of(&misnaming, &witnessed_by_copy, Some(&listed));
    let repeated = repeated.expect("built twice");
    assert_eq!((repeated.asked, repeated.misnamed.len()), (0, 0));
    assert!(repeated.holds(), "{repeated:?}");

    let gone = format!("{NONE_UNASKED}gone\tno release ships it\n");
    let (_scratch, repeated) = job_of(&source(SAID, ""), &witnessed_by_copy, Some(&gone));
    assert!(
        matches!(&repeated, Err(Error::Unshipped { program }) if program == "gone"),
        "{repeated:?}"
    );

    let (_scratch, repeated) = job_of(&source(SAID, ""), &witnessed_by_copy, None);
    assert!(
        matches!(repeated, Err(Error::Unlisted { .. })),
        "{repeated:?}"
    );

    let misread = format!("{NONE_UNASKED}stand-in\n");
    let (_scratch, repeated) = job_of(&source(SAID, ""), &witnessed_by_copy, Some(&misread));
    assert!(
        matches!(&repeated, Err(Error::Misread(refused)) if refused.line == 3),
        "{repeated:?}"
    );
}
