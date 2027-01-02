// SPDX-License-Identifier: Apache-2.0

//! The signer of decision 0115 and the lane's way to it
//! (`atomos_ci::release::sign`), on build directories, repositories and
//! keys of the tests' own. A release is built once (decision 0115 as
//! amended on 2026-12-24, D-20261224-0010): the release VM's build, the
//! package of the programs a stage-3 run tested, is signed where its
//! statement attests its list and the commit, by both halves of a key the
//! test made -- never the project's -- and the signature is of exactly that
//! build's list. Two builds compared (`release compare`) are a test of
//! repeatability, and theirs are the comparison's tests here. The key
//! sealed to a TPM is sealed to swtpm, as systemd seals the release key to
//! the laptop's.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_ci::continuous::tables::Second;
use atomos_ci::release::checks::CHECKS;
use atomos_ci::release::compare::Disagreement;
use atomos_ci::release::evidence::{REFUSAL, Report};
use atomos_ci::release::held::{FEATURES, Held, signable};
use atomos_ci::release::provenance::{Made, Side, Statement, Unattested};
use atomos_ci::release::sign::{
    ANSWER, ANSWER_WITHIN, Answer, Asked, BUILD, COMMIT, HALVES, LONGEST_FILE, Outcome, REFUSED,
    REQUEST, Refusal, STATEMENT, SUMS, compared, request, sign,
};
use atomos_ci::release::sums::{Digest, Entry};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{Strategy, prop, prop_assert, prop_assert_eq};
use proptest::proptest;

const PACKAGE: &str = "atomos_0.1.0~nightly.20261222-1_amd64.deb";
const BILL: &str = "atomos-0.1.0-nightly.20261222.cdx.json";
const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
/// The lock list of the tests' repository, and its SHA-256 (FIPS 180-4's,
/// computed apart from the code under test): what the release's statement
/// must name.
const LOCK: &str = "# the lock list of the tests' repository\nversion = 4\n";
const L: &str = "095b65218926cf8aaad877d1048146b809a2b9b245f656ec4a03bdbef6385f59";

/// The version the tests' repository makes: its workspace's, a nightly of
/// its commit's day.
const VERSION: &str = "0.1.0-nightly.20261222";

/// A commit, as Git names one, for the tests that ask no repository.
const NAMED: &str = "0123456789abcdef0123456789abcdef01234567";

/// Another.
const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";

/// A program run to its end, which must succeed: what it said.
fn succeeded(program: &str, arguments: &[&str], directory: &Path) -> String {
    let said = Run::new(program)
        .args(arguments)
        .current_dir(directory)
        .env("GIT_AUTHOR_NAME", "atomos")
        .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
        .env("GIT_COMMITTER_NAME", "atomos")
        .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
        .env("GIT_AUTHOR_DATE", "2026-12-22T10:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-12-22T10:00:00Z")
        .timeout(Timeout::Answer)
        .output()
        .expect("it ran");
    assert!(
        said.status.success(),
        "{program} {arguments:?}: {}",
        String::from_utf8_lossy(&said.stderr)
    );
    String::from_utf8_lossy(&said.stdout).trim().to_owned()
}

/// A repository of one commit, of the workspace version 0.1.0 and the lock
/// list [`LOCK`], holding the generator's file `features` where one is
/// given: its root, and the commit.
fn repository(directory: &Path, features: Option<&str>) -> (PathBuf, String) {
    let root = directory.join("repository");
    fs::create_dir_all(&root).expect("made");
    atomos_testkit::repository::made(&root, &["--initial-branch=main"]);
    fs::write(root.join("README.md"), "atomos\n").expect("written");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.1.0\"\n",
    )
    .expect("written");
    fs::write(root.join("Cargo.lock"), LOCK).expect("written");
    if let Some(features) = features {
        let path = root.join(FEATURES);
        fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        fs::write(path, features).expect("written");
    }
    succeeded("git", &["add", "--all"], &root);
    succeeded(
        "git",
        &["commit", "--quiet", "--message", "the commit"],
        &root,
    );
    let commit = succeeded("git", &["rev-parse", "HEAD"], &root);
    (root, commit)
}

/// The generator's file with the release set as a root.
const ROOTED: &str =
    "inputs\t0123456789abcdef\nworkspace\tserde 1.0.0\tstd\nrelease\tserde 1.0.0\tstd\n";

/// The entries `pairs` name.
fn entries(pairs: &[(&str, &str)]) -> Vec<Entry> {
    pairs
        .iter()
        .map(|(name, digest)| Entry {
            name: (*name).to_owned(),
            digest: Digest::of_text(digest).expect("a digest"),
        })
        .collect()
}

/// `listed` in a list's form: in the order of their names.
fn listing(listed: &[Entry]) -> Vec<u8> {
    let mut listed = listed.to_vec();
    listed.sort();
    listed
        .iter()
        .flat_map(|entry| [entry.digest.as_str(), "  ", &entry.name, "\n"])
        .collect::<String>()
        .into_bytes()
}

/// The stage-3 run the release VM's statements name.
const RUN: &str = "stage3-run-1";

/// The release VM's host: its build packages, in the reference
/// surroundings, what stage-3 run [`RUN`] tested.
const RELEASE_VM: &str = "atomos-build4";

/// A build's directory: its list of `listed` and its statement, by `host`,
/// of `commit`. The release VM packages in the reference surroundings what
/// stage-3 run [`RUN`] tested; every other host rebuilds in the changed
/// ones and names no run, as `release build` makes them.
fn builder(directory: &Path, host: &str, commit: &str, listed: &[Entry]) -> PathBuf {
    let place = directory.join(host);
    fs::create_dir_all(&place).expect("made");
    fs::write(place.join(SUMS), listing(listed)).expect("written");
    let mut sorted = listed.to_vec();
    sorted.sort();
    let release = host == RELEASE_VM;
    let statement = Statement::of(
        &Made {
            commit: commit.to_owned(),
            version: VERSION.to_owned(),
            epoch: 1_766_397_600,
            lock: Digest::of_text(L).expect("a digest"),
            toolchain: vec!["rustc 1.99.0".to_owned()],
            environment: if release { "reference" } else { "changed" }.to_owned(),
            surroundings: Vec::new(),
            tested_by: release.then(|| RUN.to_owned()),
            host: host.to_owned(),
            invocation: "test".to_owned(),
            times: (
                Second::containing(jiff::Timestamp::from_second(1).expect("a second")),
                Second::containing(jiff::Timestamp::from_second(2).expect("a second")),
            ),
        },
        &sorted,
    );
    fs::write(place.join(STATEMENT), statement.written()).expect("written");
    place
}

/// The release VM's build of `commit`, in `directory`: what is signed.
fn release_build(directory: &Path, commit: &str, listed: &[Entry]) -> PathBuf {
    builder(directory, RELEASE_VM, commit, listed)
}

/// The statement of the build in `directory` changed by `change` and
/// written back as a builder writes one.
fn restated(directory: &Path, change: impl FnOnce(&mut Statement)) {
    let path = directory.join(STATEMENT);
    let mut said = Statement::read(&fs::read_to_string(&path).expect("read")).expect("a statement");
    change(&mut said);
    fs::write(path, said.written()).expect("written");
}

/// A hybrid key of the test's own: its private halves in a credentials
/// directory, as systemd opens them for the signer's unit, and its public
/// halves in a directory of their own.
fn key(directory: &Path, name: &str) -> (PathBuf, PathBuf) {
    let credentials = directory.join(format!("{name}-credentials"));
    let public = directory.join(format!("{name}-public"));
    fs::create_dir_all(&credentials).expect("made");
    fs::create_dir_all(&public).expect("made");
    for (half, algorithm) in HALVES.iter().zip(["ED25519", "ML-DSA-87"]) {
        let private = credentials.join(half.credential);
        let private = private.to_str().expect("UTF-8");
        succeeded(
            "openssl",
            &["genpkey", "-algorithm", algorithm, "-out", private],
            directory,
        );
        let pem = public.join(half.public);
        succeeded(
            "openssl",
            &[
                "pkey",
                "-in",
                private,
                "-pubout",
                "-out",
                pem.to_str().expect("UTF-8"),
            ],
            directory,
        );
    }
    (credentials, public)
}

/// The signer: the first request that comes into `exchange` within an
/// answer's patience, signed with `credentials`.
fn signer(exchange: PathBuf, credentials: PathBuf) -> std::thread::JoinHandle<Option<Answer>> {
    std::thread::spawn(move || {
        let deadline = Instant::now() + Timeout::Answer.duration();
        while !exchange.join(REQUEST).is_dir() {
            if Instant::now() >= deadline {
                return None;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the signer's request directory looked for every 20 ms; the event it should wait on instead: the directory made, watched by inotify as atomos_testkit::run::watched waits"
            )]
            std::thread::sleep(Duration::from_millis(20));
        }
        Some(sign(&exchange, &credentials).expect("the exchange is writable"))
    })
}

/// The lane's request of `commit` from the release build `build`, answered
/// by a signer with `credentials` where one is given, its answer checked
/// with the public halves in `keys`.
fn requested(
    root: &Path,
    commit: &str,
    build: &Path,
    (credentials, keys): (Option<&Path>, &Path),
    exchange: &Path,
) -> Outcome {
    fs::create_dir_all(exchange).expect("made");
    let signer = credentials.map(|credentials| signer(exchange.to_owned(), credentials.to_owned()));
    let outcome = request(&Asked {
        root,
        keys,
        revision: commit,
        build,
        exchange,
        within: if signer.is_some() {
            Timeout::Answer.duration()
        } else {
            Duration::from_millis(300)
        },
    })
    .expect("the exchange is writable");
    if let Some(signer) = signer {
        // A signer that saw no request is ended by its own deadline.
        let _ = signer.join();
    }
    outcome
}

/// Whether `signature` of `signed` verifies with the public half `pem`.
fn verifies(signed: &Path, signature: &Path, pem: &Path) -> bool {
    Run::new("openssl")
        .args([
            OsStr::new("pkeyutl"),
            OsStr::new("-verify"),
            OsStr::new("-rawin"),
            OsStr::new("-pubin"),
            OsStr::new("-inkey"),
            pem.as_os_str(),
            OsStr::new("-in"),
            signed.as_os_str(),
            OsStr::new("-sigfile"),
            signature.as_os_str(),
        ])
        .timeout(Timeout::Answer)
        .output()
        .expect("openssl ran")
        .status
        .success()
}

/// The names of the files in `directory`, in their order as bytes.
fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn a_release_build_that_attests_its_commit_is_signed_by_both_halves_over_its_own_list() {
    // Specification, decision 0115 §2 as amended 2026-12-24: the one
    // build's statement checked against its list and the commit, then
    // signed; each signature verified by its public half (an oracle:
    // openssl, apart from the signer's own check).
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let listed = entries(&[(PACKAGE, A), (BILL, B)]);
    let build = release_build(directory.path(), &commit, &listed);
    let (credentials, keys) = key(directory.path(), "release");
    let exchange = directory.path().join("exchange");
    let outcome = requested(
        &root,
        &commit,
        &build,
        (Some(&credentials), &keys),
        &exchange,
    );
    let Outcome::Signed(answer) = outcome else {
        panic!("not signed: {outcome:?}");
    };
    assert_eq!(answer, exchange.join(ANSWER));
    // The answer is the release's files and their signatures, each half's
    // of the list and of CHECKS.txt.
    let published = format!("provenance.{RELEASE_VM}.json");
    assert_eq!(
        names_in(&answer),
        [
            "CHECKS.txt",
            "CHECKS.txt.ed25519.sig",
            "CHECKS.txt.mldsa87.sig",
            "SHA256SUMS",
            "SHA256SUMS.ed25519.sig",
            "SHA256SUMS.mldsa87.sig",
            published.as_str(),
        ]
    );
    let signed = answer.join(SUMS);
    assert_eq!(
        fs::read(&signed).expect("read"),
        fs::read(build.join(SUMS)).expect("read")
    );
    // CHECKS.txt (the coordinator's ruling (c)): the commit, the build, the
    // stage-3 run, and the statement, published beside it, by the SHA-256
    // of the file published as read back (the one SHA-256, held to FIPS
    // 180-4's vectors in atomos-cryptography's own tests).
    let checks = fs::read_to_string(answer.join(CHECKS)).expect("CHECKS.txt");
    let statement = answer.join(&published);
    assert_eq!(
        fs::read_to_string(&statement).expect("published"),
        fs::read_to_string(build.join(STATEMENT)).expect("written")
    );
    let summed = atomos_ci::digest::of_bytes(&fs::read(&statement).expect("published"));
    assert!(
        checks.contains(&format!("  Its statement: {published}, SHA-256 {summed}\n")),
        "{checks}"
    );
    assert!(
        checks.contains(&format!(
            "Built and tested: urn:atomos:builder:{RELEASE_VM}, which packaged the programs\n\
             stage-3 run {RUN} tested.\n"
        )),
        "{checks}"
    );
    assert!(checks.starts_with(&format!("atomos 0.1.0-nightly.20261222, commit {commit}\n")));
    assert!(checks.ends_with(&String::from_utf8(listing(&listed)).expect("text")));
    for half in HALVES {
        for document in [SUMS, CHECKS] {
            assert!(verifies(
                &answer.join(document),
                &answer.join(format!("{document}.{}.sig", half.name)),
                &keys.join(half.public)
            ));
        }
    }
    // The request was taken, and nothing of it is left to start the signer
    // again.
    assert!(!exchange.join(REQUEST).exists());
    assert!(!exchange.join("signing").exists());
    // The answer, made in a directory of the signer's alone, is opened to
    // the lane's group as it is moved into place, for the lane to clear.
    let mode = fs::metadata(&answer).expect("there").permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode) & 0o7777,
        0o770
    );
}

#[test]
fn a_commit_whose_release_set_is_no_root_of_the_epoch_generator_is_held_though_its_build_attests_it()
 {
    // Partition of the precondition: no file, a file with no release root.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let listed = entries(&[(PACKAGE, A)]);
    let (credentials, keys) = key(directory.path(), "release");
    for (name, features) in [
        ("none", None),
        (
            "rootless",
            Some("inputs\t0123456789abcdef\nworkspace\tserde 1.0.0\tstd\n"),
        ),
    ] {
        let place = directory.path().join(name);
        fs::create_dir_all(&place).expect("made");
        let (root, commit) = repository(&place, features);
        let build = release_build(&place, &commit, &listed);
        let exchange = place.join("exchange");
        let outcome = requested(&root, &commit, &build, (None, &keys), &exchange);
        let expected = if features.is_none() {
            Held::NoFile {
                commit: commit.clone(),
            }
        } else {
            Held::NoRoot {
                commit: commit.clone(),
            }
        };
        assert!(
            matches!(&outcome, Outcome::Held(held) if *held == expected),
            "{outcome:?}"
        );
        // Nothing was handed to the signer.
        assert!(!exchange.join(REQUEST).exists());
    }
    assert!(credentials.is_dir());
}

/// Verifies: R9.5. Technique: breaker -- one row added to the list of a
/// commit that signs, in a repository Git reads as the release does.
/// Oracle: R9.5 -- no release while a list holds a row for a shipped
/// language -- and the list, message and language the refusal names.
#[test]
fn a_commit_whose_list_holds_a_row_for_a_shipped_language_is_held() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, _) = repository(directory.path(), Some(ROOTED));
    let po = root.join("crates/atomos-alpha/po");
    fs::create_dir_all(&po).expect("made");
    let head = "# SPDX-License-Identifier: GPL-3.0-or-later\n# The messages new in the port.\n";
    fs::write(po.join("LINGUAS"), "de\n").expect("written");
    fs::write(po.join("untranslated.tsv"), head).expect("written");
    let committed = |message: &str| {
        succeeded("git", &["add", "--all"], &root);
        succeeded("git", &["commit", "--quiet", "--message", message], &root);
        succeeded("git", &["rev-parse", "HEAD"], &root)
    };
    let translated = committed("every message translated");
    assert_eq!(signable(&root, &translated), Ok(()));
    fs::write(
        po.join("untranslated.tsv"),
        format!("{head}\tSave\tnew in the port, by 1.0\n"),
    )
    .expect("written");
    let breaker = committed("a message left untranslated");
    assert_eq!(
        signable(&root, &breaker),
        Err(Held::Untranslated {
            commit: breaker.clone(),
            lists: "crates/atomos-alpha/po/untranslated.tsv: \"\\tSave\\tnew in the port, by 1.0\" (in de)".to_owned(),
        })
    );
}

#[test]
fn two_builds_of_the_same_list_agree_wherever_they_ran() {
    // Equivalence classes of two builds compared (`release compare`, a
    // test of repeatability, D-20261224-0010): the release VM's package
    // and a rebuild on another machine, in either order, and two builds on
    // the release VM itself -- each pair agrees on the list both wrote, of
    // the commit the first names.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let listed = entries(&[(PACKAGE, A), (BILL, B)]);
    let release = release_build(&directory.path().join("release"), NAMED, &listed);
    let rebuilt = builder(&directory.path().join("rebuilt"), "router", NAMED, &listed);
    let again = release_build(&directory.path().join("again"), NAMED, &listed);
    for (first, second) in [
        (&release, &rebuilt),
        (&rebuilt, &release),
        (&release, &again),
    ] {
        let (agreed, commit) = compared(first, second, None).expect("agreed");
        assert_eq!(agreed.bytes(), listing(&listed));
        assert_eq!(commit, NAMED);
    }
}

#[test]
fn a_single_changed_byte_in_any_artefact_s_sum_is_refused_naming_that_artefact_with_its_evidence() {
    // Metamorphic, each artefact in turn: two builds compared, one digit of
    // one sum changed in the second. The refusal is kept first in the
    // evidence's directory, and diffoscope's fate beside it -- here no
    // artefact's file is in a build's directory, so it has nothing to
    // compare (decision 0115 §3).
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let names = [BILL, PACKAGE, "INSTALL.txt"];
    let listed = entries(&[(names[0], A), (names[1], A), (names[2], A)]);
    let first = release_build(directory.path(), NAMED, &listed);
    let digest = format!("{}2", &A[..63]);
    for (index, name) in names.iter().enumerate() {
        let mut changed = listed.clone();
        changed[index].digest = Digest::of_text(&digest).expect("a digest");
        let place = directory.path().join(format!("changed-{index}"));
        let second = builder(&place, "router", NAMED, &changed);
        let evidence = place.join("evidence");
        let Err((refusal, report)) = compared(&first, &second, Some(&evidence)) else {
            panic!("{name} differs, and the builds were said to agree");
        };
        assert!(
            matches!(
                &refusal,
                Refusal::Disagreement(Disagreement::Differs { name: differing, .. })
                    if differing == name
            ),
            "{refusal:?}"
        );
        let said = atomos_error::said(&refusal);
        assert_eq!(
            said,
            format!(
                "{name} differs: the first build made SHA-256 {A}, the second {digest}; it is not reproduced"
            )
        );
        assert_eq!(report, Some(Report::Missing(first.join(name))));
        assert_eq!(
            fs::read_to_string(evidence.join(REFUSAL)).expect("kept"),
            format!("{said}\n")
        );
    }
}

#[test]
fn an_artefact_missing_or_extra_on_one_side_is_refused_naming_it_and_the_build_that_made_it() {
    // Partition: the artefact made by the first build alone, by the second
    // alone.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let both = entries(&[(BILL, A), (PACKAGE, B)]);
    let one = entries(&[(PACKAGE, B)]);
    for (index, (first, second, side)) in [(&both, &one, Side::First), (&one, &both, Side::Second)]
        .into_iter()
        .enumerate()
    {
        let place = directory.path().join(index.to_string());
        let first = release_build(&place, NAMED, first);
        let second = builder(&place, "router", NAMED, second);
        let Err((refusal, report)) = compared(&first, &second, None) else {
            panic!("{BILL} was made by one build alone, and the builds were said to agree");
        };
        assert!(
            matches!(
                &refusal,
                Refusal::Disagreement(Disagreement::Alone { name, side: alone })
                    if name == BILL && *alone == side
            ),
            "{refusal:?}"
        );
        assert_eq!(
            atomos_error::said(&refusal),
            format!("{BILL} was made by {side} alone: it is not reproduced")
        );
        assert_eq!(report, None);
    }
}

/// The lane's request of the release build of `commit`, made in `place`
/// and its files then changed by `change`, refused before anything is
/// handed to the signer: the refusal.
fn refused_build(
    root: &Path,
    (commit, keys): (&str, &Path),
    place: &Path,
    change: impl FnOnce(&Path),
) -> Refusal {
    let build = release_build(place, commit, &entries(&[(PACKAGE, A)]));
    change(&build);
    let exchange = place.join("exchange");
    let outcome = requested(root, commit, &build, (None, keys), &exchange);
    assert!(!exchange.join(REQUEST).exists(), "{}", place.display());
    let Outcome::Refused(refusal) = outcome else {
        panic!("{}: not refused: {outcome:?}", place.display());
    };
    refusal
}

#[test]
fn a_release_build_whose_statement_is_not_of_the_tested_package_of_the_commit_is_refused() {
    // Partition of what the one build's statement must say, one broken at
    // a time, each refused before anything is handed to the signer: the
    // commit to be released, the reference surroundings, the stage-3 run,
    // exactly the artefacts of its list; and a rebuild, which is none.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let refused = |case: &str, change: &dyn Fn(&mut Statement)| {
        refused_build(
            &root,
            (&commit, &keys),
            &directory.path().join(case),
            |build| restated(build, change),
        )
    };
    let refusal = refused("commit", &|said| {
        OTHER.clone_into(&mut said.predicate.build_definition.external_parameters.commit);
    });
    assert!(
        matches!(
            &refusal,
            Refusal::Unattested(Unattested::Commit { side: Side::Release, said, commit: asked })
                if said == OTHER && *asked == commit
        ),
        "{refusal:?}"
    );
    let refusal = refused("surroundings", &|said| {
        "changed".clone_into(
            &mut said
                .predicate
                .build_definition
                .internal_parameters
                .environment,
        );
    });
    assert!(
        matches!(
            &refusal,
            Refusal::Unattested(Unattested::Surroundings { side: Side::Release, said })
                if said == "changed"
        ),
        "{refusal:?}"
    );
    let refusal = refused("untested", &|said| {
        said.predicate
            .build_definition
            .internal_parameters
            .tested_by = None;
    });
    assert!(
        matches!(
            &refusal,
            Refusal::Unattested(Unattested::Untested {
                side: Side::Release
            })
        ),
        "{refusal:?}"
    );
    let refusal = refused("subjects", &|said| {
        B.clone_into(&mut said.subject[0].digest.sha256);
    });
    assert!(
        matches!(
            &refusal,
            Refusal::Unattested(Unattested::Subjects {
                side: Side::Release
            })
        ),
        "{refusal:?}"
    );
    assert_eq!(
        atomos_error::said(&refusal),
        "the release build's statement is not about exactly the artefacts of its list, with their sums"
    );
    // A rebuild, whatever its list, is no release.
    let place = directory.path().join("rebuild");
    let rebuild = builder(&place, "router", &commit, &entries(&[(PACKAGE, A)]));
    let outcome = requested(
        &root,
        &commit,
        &rebuild,
        (None, &keys),
        &place.join("exchange"),
    );
    assert!(
        matches!(
            &outcome,
            Outcome::Refused(Refusal::Unattested(Unattested::Surroundings { side: Side::Release, said }))
                if said == "changed"
        ),
        "{outcome:?}"
    );
}

#[test]
fn a_release_build_whose_version_or_lock_list_is_not_its_commit_s_is_refused_by_the_lane() {
    // Partition of the inputs the lane holds the statement to, read from
    // the repository: the version the commit makes (its workspace's, a
    // nightly of its day) and its lock list's SHA-256, each broken alone in
    // the statement, and then in the commit. Each is refused
    // before anything is handed to the signer, which reads no repository
    // and could not tell. The statement is otherwise whole: the commit, the
    // reference surroundings, the run and the list all hold.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let refused = |case: &str, change: &dyn Fn(&mut Statement)| {
        refused_build(
            &root,
            (&commit, &keys),
            &directory.path().join(case),
            |build| restated(build, change),
        )
    };
    let refusal = refused("version", &|said| {
        "0.1.0-nightly.20261223"
            .clone_into(&mut said.predicate.build_definition.external_parameters.version);
    });
    assert_eq!(
        atomos_error::said(&refusal),
        format!(
            "the release build's statement names the version \"0.1.0-nightly.20261223\", where the commit makes \"{VERSION}\""
        )
    );
    assert!(
        matches!(
            &refusal,
            Refusal::Unattested(Unattested::Source {
                side: Side::Release,
                what: "the version",
                ..
            })
        ),
        "{refusal:?}"
    );
    let refusal = refused("lock", &|said| {
        let lock = said
            .predicate
            .build_definition
            .resolved_dependencies
            .iter_mut()
            .find(|dependency| dependency.name.as_deref() == Some("Cargo.lock"))
            .expect("the lock list");
        lock.digest.sha256 = Some(A.to_owned());
    });
    assert_eq!(
        atomos_error::said(&refusal),
        format!(
            "the release build's statement names the lock list's SHA-256 \"{A}\", where the commit makes \"{L}\""
        )
    );
    // A commit of another lock list, the build's statement unchanged:
    // the lane reads the lock list of the commit it is asked, not the
    // statement's.
    fs::write(root.join("Cargo.lock"), "version = 4\n").expect("written");
    succeeded(
        "git",
        &["commit", "--quiet", "--all", "--message", "relocked"],
        &root,
    );
    let relocked = succeeded("git", &["rev-parse", "HEAD"], &root);
    let refusal = refused_build(
        &root,
        (&relocked, &keys),
        &directory.path().join("relocked"),
        |_| (),
    );
    assert!(
        matches!(
            &refusal,
            Refusal::Unattested(Unattested::Source { what: "the lock list's SHA-256", said, made, .. })
                if said == L && made != L
        ),
        "{refusal:?}"
    );
}

#[test]
fn a_release_build_whose_list_or_statement_is_none_is_refused() {
    // Partition of the build's files: a statement that is none, a list
    // that is none, a list that is not there.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let refused = |case: &str, change: &dyn Fn(&Path)| {
        refused_build(
            &root,
            (&commit, &keys),
            &directory.path().join(case),
            change,
        )
    };
    let refusal = refused("statement", &|build| {
        fs::write(build.join(STATEMENT), "{}").expect("written");
    });
    assert!(
        matches!(
            &refusal,
            Refusal::Statement {
                side: Side::Release,
                ..
            }
        ),
        "{refusal:?}"
    );
    let refusal = refused("list", &|build| {
        fs::write(build.join(SUMS), "x\n").expect("written");
    });
    assert!(matches!(&refusal, Refusal::List { .. }), "{refusal:?}");
    assert!(
        atomos_error::said(&refusal)
            .starts_with("the release build's SHA256SUMS is not a list of sums: line 1 "),
        "{refusal:?}"
    );
    let refusal = refused("unread", &|build| {
        fs::remove_file(build.join(SUMS)).expect("removed");
    });
    assert!(
        matches!(&refusal, Refusal::Unread { path, .. } if path.ends_with(SUMS)),
        "{refusal:?}"
    );
}

#[test]
fn a_build_s_file_beyond_the_longest_is_refused_unread() {
    // Boundary values of a file's length: at the bound it is read, and
    // refused as no list; one byte beyond it is refused unread.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let listed = entries(&[(PACKAGE, A)]);
    for (length, beyond, exchange) in [(LONGEST_FILE, false, "v"), (LONGEST_FILE + 1, true, "u")] {
        let length = usize::try_from(length).expect("a length");
        let long = release_build(
            &directory.path().join(format!("long-{exchange}")),
            &commit,
            &listed,
        );
        fs::write(long.join(SUMS), vec![b'a'; length]).expect("written");
        let outcome = requested(
            &root,
            &commit,
            &long,
            (None, &keys),
            &directory.path().join(exchange),
        );
        let refused = if beyond {
            matches!(&outcome, Outcome::Refused(Refusal::Oversized { path }) if path == &long.join(SUMS))
        } else {
            matches!(&outcome, Outcome::Refused(Refusal::List { .. }))
        };
        assert!(refused, "{length}: {outcome:?}");
    }
}

#[test]
fn a_signature_by_a_key_that_is_not_the_project_s_is_refused_by_the_lane() {
    // The TPM holds another key than the public halves the repository
    // publishes: signed, and refused as no release.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (credentials, _) = key(directory.path(), "held");
    let (_, published) = key(directory.path(), "published");
    let listed = entries(&[(PACKAGE, A)]);
    let build = release_build(directory.path(), &commit, &listed);
    let outcome = requested(
        &root,
        &commit,
        &build,
        (Some(&credentials), &published),
        &directory.path().join("exchange"),
    );
    let Outcome::Refused(refusal @ Refusal::Openssl { .. }) = outcome else {
        panic!("not refused by openssl: {outcome:?}");
    };
    assert!(
        atomos_error::said(&refusal)
            .starts_with("openssl did not verify the ed25519 signature of SHA256SUMS with "),
        "{refusal:?}"
    );
}

/// The tests' repository of [`repository`], its release set carrying
/// beside the command line `standin`, a program under GPL-2.0-only, in a
/// second commit: its root, and that commit.
fn with_a_program_under_the_gpl_2(directory: &Path) -> (PathBuf, String) {
    let (root, _) = repository(directory, Some(ROOTED));
    let manifest = |name: &str, program: &str, licence: &str| {
        format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"{licence}\"\n\n[[bin]]\nname = \"{program}\"\npath = \"src/main.rs\"\n"
        )
    };
    for (path, text) in [
        (
            "crates/atomos-cli/Cargo.toml",
            manifest("atomos-cli", "atomos", "Apache-2.0"),
        ),
        ("crates/atomos-cli/src/main.rs", "fn main() {}\n".to_owned()),
        (
            "crates/atomos-standin/Cargo.toml",
            manifest("atomos-standin", "standin", "GPL-2.0-only"),
        ),
        (
            "crates/atomos-standin/src/main.rs",
            "fn main() {}\n".to_owned(),
        ),
        (
            "crates/atomos-programs/programs.tsv",
            "standin\tatomos-standin\tusr/bin\trelease\tbeside\n".to_owned(),
        ),
    ] {
        let path = root.join(path);
        fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        fs::write(path, text).expect("written");
    }
    succeeded("git", &["add", "--all"], &root);
    succeeded(
        "git",
        &["commit", "--quiet", "--message", "the Shell"],
        &root,
    );
    let commit = succeeded("git", &["rev-parse", "HEAD"], &root);
    (root, commit)
}

/// Verifies: the GPL, version 2, section 3 -- the signing lane signs no
/// release whose set carries a program under GPL-2.0-only and whose list
/// names no source of it beside it (brief item 2). Technique: the lane's
/// request of a release build listing the package alone, then the same
/// build listing the source too. Oracle: specification -- the refusal's
/// words; with the source listed, the request goes on to the signer.
#[test]
fn a_lane_refuses_a_release_of_a_gpl_2_program_whose_list_holds_no_source() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = with_a_program_under_the_gpl_2(directory.path());
    let (_, keys) = key(directory.path(), "release");
    let exchange = directory.path().join("exchange");
    let source = atomos_ci::release::source::file_name("standin", VERSION);

    let unsourced = directory.path().join("unsourced");
    let build = release_build(&unsourced, &commit, &entries(&[(PACKAGE, A)]));
    let outcome = requested(&root, &commit, &build, (None, &keys), &exchange);
    let Outcome::Refused(Refusal::Unsourced(unsourced)) = &outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(
        atomos_error::said(unsourced.as_ref()),
        format!(
            "the release carries standin, conveyed under GPL-2.0-only, and its SHA256SUMS lists no {source}, its complete corresponding source, beside it (the GPL, version 2, section 3): build the release with the commit's own `cargo xtask release build`, which writes the source and builds the program from it"
        )
    );
    assert!(
        !exchange.join(REQUEST).exists(),
        "nothing handed to the signer"
    );

    let sourced = directory.path().join("sourced");
    let build = release_build(&sourced, &commit, &entries(&[(PACKAGE, A), (&source, B)]));
    let outcome = requested(&root, &commit, &build, (None, &keys), &exchange);
    assert!(
        matches!(outcome, Outcome::Refused(Refusal::Unanswered)),
        "{outcome:?}"
    );
}

#[test]
fn a_lane_whose_signer_does_not_answer_is_refused_and_says_so() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let listed = entries(&[(PACKAGE, A)]);
    let build = release_build(directory.path(), &commit, &listed);
    let exchange = directory.path().join("exchange");
    let outcome = requested(&root, &commit, &build, (None, &keys), &exchange);
    assert!(
        matches!(outcome, Outcome::Refused(Refusal::Unanswered)),
        "{outcome:?}"
    );
    // The request waits there for the signer, whole -- the commit, and the
    // build's list and statement as the build wrote them -- and in the
    // group's modes whatever the lane's mask: directories 2770, files 0660,
    // for the seam, another account of the group, to remove once it
    // answered.
    let request = exchange.join(REQUEST);
    assert_eq!(
        fs::read_to_string(request.join(COMMIT)).expect("read"),
        format!("{commit}\n")
    );
    for name in [SUMS, STATEMENT] {
        assert_eq!(
            fs::read(request.join(BUILD).join(name)).expect("read"),
            fs::read(build.join(name)).expect("read"),
            "{name}"
        );
    }
    let mode = |path: &Path| {
        std::os::unix::fs::PermissionsExt::mode(&fs::metadata(path).expect("there").permissions())
            & 0o7777
    };
    for directory in [request.clone(), request.join(BUILD)] {
        assert_eq!(mode(&directory), 0o2770, "{}", directory.display());
    }
    for file in [
        request.join(COMMIT),
        request.join(BUILD).join(SUMS),
        request.join(BUILD).join(STATEMENT),
    ] {
        assert_eq!(mode(&file), 0o660, "{}", file.display());
    }

    // State transition: a request the signer never took gives way to the
    // next lane's.
    fs::write(exchange.join(REQUEST).join(COMMIT), "stale\n").expect("written");
    let outcome = requested(&root, &commit, &build, (None, &keys), &exchange);
    assert!(
        matches!(outcome, Outcome::Refused(Refusal::Unanswered)),
        "{outcome:?}"
    );
    assert_eq!(
        fs::read_to_string(exchange.join(REQUEST).join(COMMIT)).expect("read"),
        format!("{commit}\n")
    );
}

/// A request in `exchange`, made by hand as the lane makes one: `commit`,
/// and the release VM's build of `listed`. Its build's directory, for a
/// test to change.
fn handed(exchange: &Path, commit: &str, listed: &[Entry]) -> PathBuf {
    let request = exchange.join(REQUEST);
    fs::create_dir_all(&request).expect("made");
    fs::write(request.join(COMMIT), format!("{commit}\n")).expect("written");
    let made = release_build(&request, commit, listed);
    moved(
        Name::path(&made),
        Name::path(&request.join(BUILD)),
        Existing::Refused,
    )
    .expect("moved");
    request.join(BUILD)
}

#[test]
fn the_signer_checks_for_itself_and_signs_nothing_it_was_not_given_to_check() {
    // State transitions of the seam: no request, a request handed straight
    // into the exchange whose list is not the one its statement attests,
    // whose list is no list, which names no commit, and a half not opened.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, _) = key(directory.path(), "release");
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    assert!(matches!(sign(&exchange, &credentials), Ok(Answer::Nothing)));

    // A refused request's answer is its refusal alone.
    let refused = |exchange: &Path| {
        let answer = exchange.join(ANSWER);
        assert_eq!(names_in(&answer), [REFUSED]);
        fs::read_to_string(answer.join(REFUSED)).expect("the refusal")
    };
    let build = handed(&exchange, NAMED, &entries(&[(PACKAGE, A)]));
    fs::write(build.join(SUMS), listing(&entries(&[(PACKAGE, B)]))).expect("written");
    let answer = sign(&exchange, &credentials).expect("answered");
    assert!(
        matches!(
            answer,
            Answer::Refused(Refusal::Unattested(Unattested::Subjects {
                side: Side::Release
            }))
        ),
        "{answer:?}"
    );
    assert_eq!(
        refused(&exchange),
        "the release build's statement is not about exactly the artefacts of its list, with their sums\n"
    );
    assert!(!exchange.join(REQUEST).exists());
    assert!(!exchange.join("signing").exists());

    let build = handed(&exchange, NAMED, &entries(&[(PACKAGE, A)]));
    fs::write(build.join(SUMS), "").expect("written");
    let answer = sign(&exchange, &credentials).expect("answered");
    assert!(
        matches!(answer, Answer::Refused(Refusal::List { .. })),
        "{answer:?}"
    );
    assert!(refused(&exchange).starts_with("the release build's SHA256SUMS is not a list of sums"));

    // A file where the signer makes its answer's directory, left by
    // another account of the group, gives way to it.
    fs::write(exchange.join(format!("{ANSWER}.part")), "planted").expect("written");
    handed(&exchange, "main", &entries(&[(PACKAGE, A)]));
    assert!(matches!(
        sign(&exchange, &credentials),
        Ok(Answer::Refused(Refusal::NoCommit))
    ));
    assert_eq!(refused(&exchange), "the request names no commit\n");

    let unopened = directory.path().join("unopened");
    fs::create_dir_all(&unopened).expect("made");
    handed(&exchange, NAMED, &entries(&[(PACKAGE, A)]));
    assert!(matches!(
        sign(&exchange, &unopened),
        Ok(Answer::Refused(Refusal::Unopened {
            credential: "atomos-release-ed25519"
        }))
    ));
    assert!(
        refused(&exchange).starts_with("no atomos-release-ed25519 in the credentials directory")
    );
}

#[test]
fn one_exchange_signs_twice_in_a_row_with_a_refusal_between() {
    // State transitions of the exchange's life (the coordinator: #2 first):
    // signed, refused, signed again -- each request moved in by the lane,
    // taken and removed by the signer, each answer cleared by the next lane.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (credentials, keys) = key(directory.path(), "release");
    let unopened = directory.path().join("unopened");
    fs::create_dir_all(&unopened).expect("made");
    let listed = entries(&[(PACKAGE, A)]);
    let build = release_build(directory.path(), &commit, &listed);
    let exchange = directory.path().join("exchange");
    for (credentials, signed) in [
        (&credentials, true),
        (&unopened, false),
        (&credentials, true),
    ] {
        let outcome = requested(
            &root,
            &commit,
            &build,
            (Some(credentials), &keys),
            &exchange,
        );
        assert_eq!(matches!(outcome, Outcome::Signed(_)), signed, "{outcome:?}");
        assert!(!exchange.join(REQUEST).exists());
        assert!(!exchange.join("signing").exists());
    }
}

#[test]
fn checks_txt_is_the_same_bytes_for_the_same_request_and_nothing_where_one_thing_differs() {
    // Invariant (the coordinator's ruling (c)): the same inputs give the
    // same CHECKS.txt; metamorphic: one changed digest, commit, surroundings
    // or run writes nothing and signs nothing.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, _) = key(directory.path(), "release");
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let listed = entries(&[(PACKAGE, A)]);
    let checks = || {
        handed(&exchange, NAMED, &listed);
        let answer = sign(&exchange, &credentials).expect("answered");
        assert!(matches!(answer, Answer::Signed), "{answer:?}");
        fs::read(exchange.join(ANSWER).join(CHECKS)).expect("CHECKS.txt")
    };
    assert_eq!(checks(), checks());

    for case in ["digest", "commit", "surroundings", "run"] {
        let build = handed(&exchange, NAMED, &listed);
        match case {
            "digest" => {
                fs::write(build.join(SUMS), listing(&entries(&[(PACKAGE, B)]))).expect("written");
            }
            "commit" => restated(&build, |said| {
                OTHER.clone_into(&mut said.predicate.build_definition.external_parameters.commit);
            }),
            "surroundings" => restated(&build, |said| {
                "changed".clone_into(
                    &mut said
                        .predicate
                        .build_definition
                        .internal_parameters
                        .environment,
                );
            }),
            _ => restated(&build, |said| {
                said.predicate
                    .build_definition
                    .internal_parameters
                    .tested_by = None;
            }),
        }
        let answer = sign(&exchange, &credentials).expect("answered");
        assert!(matches!(answer, Answer::Refused(_)), "{case}: {answer:?}");
        assert_eq!(names_in(&exchange.join(ANSWER)), [REFUSED], "{case}");
    }
}

/// A list of sums, one to five artefacts.
fn lists() -> impl Strategy<Value = Vec<Entry>> {
    prop::collection::btree_map("[a-z0-9][a-z0-9._~+-]{0,12}", "[0-9a-f]{64}", 1..5).prop_map(
        |map| {
            map.into_iter()
                .map(|(name, digest)| Entry {
                    name,
                    digest: Digest::of_text(&digest).expect("a digest"),
                })
                .collect()
        },
    )
}

proptest! {
    // Each case makes two signatures with openssl, an ML-DSA-87 one
    // among them: sixteen cases keep the property within seconds.
    #![proptest_config(atomos_testkit::properties::with_cases(16))]

    #[test]
    fn what_the_signer_signs_is_exactly_the_list_its_build_attests(
        attested in lists(),
        other in lists(),
        same in proptest::bool::ANY,
    ) {
        // Invariant: a request's statement attests `attested`, its list is
        // `listed`; signed exactly where the list is the one attested, and
        // then the signed bytes are the list's, verified by openssl.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (credentials, keys) = key(directory.path(), "release");
        let listed = if same { attested.clone() } else { other };
        let exchange = directory.path().join("exchange");
        let build = handed(&exchange, NAMED, &attested);
        fs::write(build.join(SUMS), listing(&listed)).expect("written");
        let answer = sign(&exchange, &credentials).expect("answered");
        let (attested, listed) = (listing(&attested), listing(&listed));
        let signed = exchange.join(ANSWER).join(SUMS);
        if attested == listed {
            prop_assert!(matches!(answer, Answer::Signed), "{:?}", answer);
            prop_assert_eq!(fs::read(&signed).expect("read"), listed);
            for half in HALVES {
                let signature = exchange.join(ANSWER).join(format!("{}.{}.sig", SUMS, half.name));
                let verified = verifies(&signed, &signature, &keys.join(half.public));
                prop_assert!(verified, "the {} signature does not verify", half.name);
            }
        } else {
            prop_assert!(
                matches!(
                    answer,
                    Answer::Refused(Refusal::Unattested(Unattested::Subjects { side: Side::Release }))
                ),
                "{:?}",
                answer
            );
            prop_assert_eq!(names_in(&exchange.join(ANSWER)), [REFUSED]);
        }
    }
}

#[test]
fn a_key_sealed_to_one_tpm_signs_where_that_tpm_opens_it_and_another_tpm_opens_nothing() {
    // The seam as the laptop holds it: each private half sealed to a TPM
    // with systemd-creds -- swtpm here, never the release key -- and opened
    // by the same systemd into the signer's credentials directory; a TPM
    // that is not the one sealed to opens nothing, and nothing is signed.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (made, keys) = key(directory.path(), "release");
    let sealed = directory.path().join("sealed");
    let opened = directory.path().join("opened");
    let elsewhere = directory.path().join("elsewhere");
    for place in [&sealed, &opened, &elsewhere] {
        fs::create_dir_all(place).expect("made");
    }
    let tpm = atomos_testkit::qemu::manufactured(&directory.path().join("tpm"));
    let other = atomos_testkit::qemu::manufactured(&directory.path().join("other-tpm"));
    let creds = |(directory, by): (&Path, String), arguments: &[&str]| {
        // systemd-creds seals and opens with the TPM alone as root, which a
        // user namespace of the test's own makes it, and asks no service.
        let said = Run::new("unshare")
            .current_dir(directory)
            .args(["--map-root-user", "systemd-creds"])
            .args([format!("--tpm2-device={by}")])
            .args(arguments)
            .timeout(Timeout::Answer)
            .output()
            .expect("systemd-creds ran");
        (
            said.status.success(),
            String::from_utf8_lossy(&said.stderr).into_owned(),
        )
    };
    {
        let _served = atomos_testkit::qemu::Served::of(&tpm);
        for half in HALVES {
            let cred = sealed.join(half.credential);
            let (done, said) = creds(
                (tpm.directory(), tpm.served_by()),
                &[
                    "encrypt",
                    "--with-key=tpm2",
                    "--tpm2-pcrs=",
                    &format!("--name={}", half.credential),
                    made.join(half.credential).to_str().expect("UTF-8"),
                    cred.to_str().expect("UTF-8"),
                ],
            );
            assert!(done, "sealed: {said}");
            let (done, said) = creds(
                (tpm.directory(), tpm.served_by()),
                &[
                    "decrypt",
                    &format!("--name={}", half.credential),
                    cred.to_str().expect("UTF-8"),
                    opened.join(half.credential).to_str().expect("UTF-8"),
                ],
            );
            assert!(done, "opened: {said}");
        }
    }
    {
        let _served = atomos_testkit::qemu::Served::of(&other);
        for half in HALVES {
            let (done, _) = creds(
                (other.directory(), other.served_by()),
                &[
                    "decrypt",
                    &format!("--name={}", half.credential),
                    sealed.join(half.credential).to_str().expect("UTF-8"),
                    elsewhere.join(half.credential).to_str().expect("UTF-8"),
                ],
            );
            assert!(!done, "another TPM opened the {} half", half.name);
        }
    }
    let listed = entries(&[(PACKAGE, A)]);
    let exchange = directory.path().join("exchange");
    handed(&exchange, NAMED, &listed);
    assert!(matches!(sign(&exchange, &opened), Ok(Answer::Signed)));
    for half in HALVES {
        assert!(verifies(
            &exchange.join(ANSWER).join(SUMS),
            &exchange
                .join(ANSWER)
                .join(format!("{}.{}.sig", SUMS, half.name)),
            &keys.join(half.public)
        ));
    }
    handed(&exchange, NAMED, &listed);
    assert!(matches!(
        sign(&exchange, &elsewhere),
        Ok(Answer::Refused(Refusal::Unopened { .. }))
    ));
}

#[test]
fn the_signer_s_unit_opens_each_half_the_signer_reads_and_starts_it_on_the_lane_s_request() {
    // Specification: the unit and the program name the same credentials,
    // the same exchange directory and the request the lane moves into it.
    let jobs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/jobs");
    let read = |name: &str| fs::read_to_string(jobs.join(name)).expect("the unit");
    let values = |text: &str, key: &str| -> Vec<String> {
        text.lines()
            .filter_map(|line| line.strip_prefix(key))
            .map(str::to_owned)
            .collect()
    };
    let service = read("atomos-release-sign.service");
    assert_eq!(
        values(&service, "LoadCredentialEncrypted="),
        HALVES.map(|half| half.credential.to_owned())
    );
    let exchange = "/var/lib/atomos-release-sign";
    assert_eq!(
        values(&service, "ExecStart="),
        [format!(
            "/usr/local/libexec/atomos/atomos-xtask release sign {exchange}"
        )]
    );
    assert_eq!(values(&service, "ReadWritePaths="), [exchange]);
    assert_eq!(
        values(&read("atomos-release-sign.path"), "PathExists="),
        [format!("{exchange}/{REQUEST}")]
    );
    assert!(
        read("tmpfiles.d/atomos-release-sign.conf")
            .lines()
            .any(|line| line == format!("d {exchange} 2770 root atomos-release -"))
    );
    assert_eq!(values(&service, "SupplementaryGroups="), ["atomos-release"]);
    // The signer's unit ends it when the lane stops waiting.
    assert_eq!(
        values(&service, "TimeoutStartSec="),
        [format!("{}min", ANSWER_WITHIN.as_secs() / 60)]
    );
}

#[test]
fn a_signer_that_refuses_is_said_by_the_lane_and_an_answer_of_another_list_is_refused() {
    // The lane trusts no answer: the signer's refusal is said as its own,
    // and an answer that holds another list than the build's, or none, is
    // no signature.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let listed = entries(&[(PACKAGE, A)]);
    let build = release_build(directory.path(), &commit, &listed);
    let unopened = directory.path().join("unopened");
    fs::create_dir_all(&unopened).expect("made");
    let outcome = requested(
        &root,
        &commit,
        &build,
        (Some(&unopened), &keys),
        &directory.path().join("refusing"),
    );
    let Outcome::Refused(Refusal::Seam(why)) = outcome else {
        panic!("not the signer's refusal: {outcome:?}");
    };
    assert!(
        why.starts_with("no atomos-release-ed25519 in the credentials directory"),
        "{why}"
    );
    // A refusal of the signer's is read as a request's files are: no
    // longer than the longest, or refused unread.
    let longest = usize::try_from(LONGEST_FILE).expect("a length");
    for (name, answer) in [
        ("another", vec![(SUMS, listing(&entries(&[(PACKAGE, B)])))]),
        (
            "another-checks",
            vec![(SUMS, listing(&listed)), (CHECKS, b"forged\n".to_vec())],
        ),
        (
            "oversized-refusal",
            vec![(REFUSED, vec![b'x'; longest + 1])],
        ),
        ("empty", Vec::new()),
    ] {
        let exchange = directory.path().join(name);
        fs::create_dir_all(&exchange).expect("made");
        let forger = {
            let exchange = exchange.clone();
            std::thread::spawn(move || {
                let deadline = Instant::now() + Timeout::Answer.duration();
                while !exchange.join(REQUEST).is_dir() && Instant::now() < deadline {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "debt (ci/pauses.tsv): the signer's request directory looked for every 20 ms; the event it should wait on instead: the directory made, watched by inotify as atomos_testkit::run::watched waits"
                    )]
                    std::thread::sleep(Duration::from_millis(20));
                }
                let part = exchange.join("answer.part");
                fs::create_dir_all(&part).expect("made");
                for (file, bytes) in answer {
                    fs::write(part.join(file), bytes).expect("written");
                }
                moved(
                    Name::path(&part),
                    Name::path(&exchange.join(ANSWER)),
                    Existing::Refused,
                )
                .expect("moved");
            })
        };
        let outcome = request(&Asked {
            root: &root,
            keys: &keys,
            revision: &commit,
            build: &build,
            exchange: &exchange,
            within: Timeout::Answer.duration(),
        })
        .expect("the exchange is writable");
        forger.join().expect("the forger ended");
        match name {
            "another" => assert!(
                matches!(&outcome, Outcome::Refused(Refusal::Another(file)) if file == SUMS),
                "{outcome:?}"
            ),
            "another-checks" => assert!(
                matches!(&outcome, Outcome::Refused(Refusal::Another(file)) if file == CHECKS),
                "{outcome:?}"
            ),
            "oversized-refusal" => assert!(
                matches!(&outcome, Outcome::Refused(Refusal::Oversized { path })
                    if path == &exchange.join(ANSWER).join(REFUSED)),
                "{outcome:?}"
            ),
            _ => assert!(
                matches!(outcome, Outcome::Refused(Refusal::Unread { .. })),
                "{outcome:?}"
            ),
        }
    }
}

/// A repository whose `ci/release-package.sh` is `script`, its commit on
/// `main`.
fn packaged_by(directory: &Path, script: &str) -> PathBuf {
    let root = directory.join("repository");
    fs::create_dir_all(root.join("ci")).expect("made");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nversion = \"0.1.0\"\n",
    )
    .expect("written");
    fs::write(root.join("Cargo.lock"), "version = 4\n").expect("written");
    fs::write(root.join("ci/release-package.sh"), script).expect("written");
    atomos_testkit::repository::made(&root, &["--initial-branch=main"]);
    succeeded("git", &["add", "--all"], &root);
    succeeded(
        "git",
        &["commit", "--quiet", "--message", "a release"],
        &root,
    );
    root
}

#[test]
fn a_release_build_past_its_deadline_is_ended_and_leaves_no_release() {
    // Boundary of the deadline: a build of the commit's own script that
    // sleeps past a second given to it.
    use atomos_ci::release::build::{Asked, Environment, build};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    // It sleeps as long as a test waits for an answer at the most: a build
    // that held no deadline ends there, and the test fails at once, saying
    // so, and leaves nothing running.
    let script = format!(
        "#!/bin/bash\nexec sleep {}\n",
        Timeout::Answer.duration().as_secs()
    );
    let root = packaged_by(directory.path(), &script);
    let builds = directory.path().join("builds");
    let started = Instant::now();
    let built = build(
        &Asked {
            root: &root,
            environment: Environment::Reference,
            tested_by: Some(RUN),
            revision: "main",
            builds: &builds,
            within: Duration::from_secs(1),
            stop: None,
        },
        &atomos_output::Output::kept(false).0,
    );
    let Err(error) = built else {
        panic!(
            "the build was not ended at its deadline of 1 s: it came out {built:?} after {:?}",
            started.elapsed()
        );
    };
    assert!(
        started.elapsed() < Timeout::Answer.duration(),
        "{:?}: {}",
        started.elapsed(),
        atomos_error::said(&error)
    );
    assert!(
        atomos_error::said(&error)
            .starts_with("ci/release-package.sh ran past its 1 s and was ended; its log is "),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        !builds
            .join(succeeded("git", &["rev-parse", "HEAD"], &root))
            .exists()
    );
}

#[test]
fn a_release_build_whose_job_is_asked_to_end_ends_its_script_and_says_so() {
    // State transition: the job that builds the release -- stage 3's -- is
    // asked to end while ci/release-package.sh runs, well within its
    // deadline: the script is ended and reaped, the build says why, and no
    // release is left.
    use std::sync::atomic::{AtomicBool, Ordering};

    use atomos_ci::release::build::{Asked, Environment, Error, WITHIN, build};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = packaged_by(
        directory.path(),
        "#!/bin/bash\necho $$ > \"$(dirname \"$1\")/pid.part\"\nmv \"$(dirname \"$1\")/pid.part\" \"$(dirname \"$1\")/pid\"\nexec sleep 600\n",
    );
    let builds = directory.path().join("builds");
    let commit = succeeded("git", &["rev-parse", "HEAD"], &root);
    let pid = builds.join(format!("{commit}.work/pid"));
    let stop = AtomicBool::new(false);
    let (error, script) = std::thread::scope(|scope| {
        let asker = scope.spawn(|| {
            let deadline = Instant::now() + Timeout::Answer.duration();
            while !pid.is_file() && Instant::now() < deadline {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the build's pid file looked for every 20 ms; the event it should wait on instead: the file made, watched by inotify as atomos_testkit::run::watched waits"
                )]
                std::thread::sleep(Duration::from_millis(20));
            }
            let script = fs::read_to_string(&pid).expect("the script's process");
            stop.store(true, Ordering::SeqCst);
            script.trim().to_owned()
        });
        let error = build(
            &Asked {
                root: &root,
                environment: Environment::Reference,
                tested_by: Some(RUN),
                revision: "main",
                builds: &builds,
                within: WITHIN,
                stop: Some(&stop),
            },
            &atomos_output::Output::kept(false).0,
        )
        .expect_err("ended");
        (error, asker.join().expect("the asker ended"))
    });
    assert!(
        matches!(error, Error::Stopped { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        atomos_error::said(&error).starts_with(
            "the job that builds the release was asked to end, and ended ci/release-package.sh; its log is "
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        !Path::new("/proc").join(&script).exists(),
        "{script} outlived the build"
    );
    assert!(!builds.join(&commit).exists());
}
