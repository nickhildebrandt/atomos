// SPDX-License-Identifier: Apache-2.0

//! The signer of decision 0115 and the lane's way to it
//! (`atomos_ci::release::sign`), on builders' directories, repositories and
//! keys of the tests' own: a release is signed only where both builders'
//! lists are the same bytes and both statements attest them, by both halves
//! of a key the test made -- never the project's -- and the signature is
//! of exactly the bytes compared. The key sealed to a TPM is sealed to
//! swtpm, as systemd seals the release key to the laptop's.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_ci::release::build::WITHIN;
use atomos_ci::release::compare::{Disagreement, Side};
use atomos_ci::release::evidence;
use atomos_ci::release::held::{FEATURES, Held, MAKESHIFTS, signable};
use atomos_ci::release::provenance::Unattested;
use atomos_ci::release::sign::{
    ANSWER, ANSWER_WITHIN, Answer, Asked, COMMIT, FIRST, HALVES, LONGEST_FILE, Outcome, REFUSED,
    REQUEST, Refusal, SECOND, request, sign,
};
use atomos_release_record::checks::{CHECKS, SUMS};
use atomos_release_record::statement::{Made, Statement};
use atomos_release_record::sums::{Digest, Entry};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{Strategy, prop, prop_assert, prop_assert_eq};
use proptest::proptest;

const PACKAGE: &str = "atomos_0.1.0~nightly.20261222-1_amd64.deb";
const BILL: &str = "atomos-0.1.0-nightly.20261222.cdx.json";
const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const L: &str = "3333333333333333333333333333333333333333333333333333333333333333";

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

/// A repository of one commit, holding the generator's file `features`
/// where one is given: its root, and the commit.
fn repository(directory: &Path, features: Option<&str>) -> (PathBuf, String) {
    let root = directory.join("repository");
    fs::create_dir_all(&root).expect("made");
    succeeded("git", &["init", "--quiet", "--initial-branch=main"], &root);
    fs::write(root.join("README.md"), "atomos\n").expect("written");
    if let Some(features) = features {
        let path = root.join(FEATURES);
        fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        fs::write(path, features).expect("written");
    }
    // A release's commit ships no makeshift: its list holds no member.
    listed_makeshifts(&root, EMPTIED);
    succeeded("git", &["add", "--all"], &root);
    succeeded(
        "git",
        &["commit", "--quiet", "--message", "the commit"],
        &root,
    );
    let commit = succeeded("git", &["rev-parse", "HEAD"], &root);
    (root, commit)
}

/// The list of makeshifts of a commit that ships none.
const EMPTIED: &str = "pub enum Makeshift {}\n";

/// The list of makeshifts `text` written into the repository at `root`.
fn listed_makeshifts(root: &Path, text: &str) {
    let path = root.join(MAKESHIFTS);
    fs::create_dir_all(path.parent().expect("a directory")).expect("made");
    fs::write(path, text).expect("written");
}

/// The generator's file with the release set as a root.
const ROOTED: &str = "inputs\tabc\nworkspace\tserde 1.0.0\tstd\nrelease\tserde 1.0.0\tstd\n";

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

/// A builder's directory: its list of `listed` and its statement, by
/// `host`, of `commit`. The release VM packages in the reference
/// surroundings what stage-3 run [`RUN`] tested, every other host rebuilds
/// in the changed ones, as the jobs do.
fn builder(directory: &Path, host: &str, commit: &str, listed: &[Entry]) -> PathBuf {
    let place = directory.join(host);
    fs::create_dir_all(&place).expect("made");
    fs::write(place.join(SUMS), listing(listed)).expect("written");
    let mut sorted = listed.to_vec();
    sorted.sort();
    let statement = Statement::of(
        &Made {
            commit: commit.to_owned(),
            version: "0.1.0-nightly.20261222".to_owned(),
            epoch: 1_766_397_600,
            lock: Digest::of_text(L).expect("a digest"),
            toolchain: vec!["rustc 1.99.0".to_owned()],
            environment: if host == "atomos-build4" {
                "reference"
            } else {
                "changed"
            }
            .to_owned(),
            surroundings: Vec::new(),
            tested_by: (host == "atomos-build4").then(|| RUN.to_owned()),
            host: host.to_owned(),
            invocation: "test".to_owned(),
            times: (1, 2),
        },
        &sorted,
    );
    fs::write(place.join("provenance.json"), statement.written()).expect("written");
    place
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

/// The lane's request of `commit` from `first` and `second`, answered by a
/// signer with `credentials` where one is given, its answer checked with
/// the public halves in `keys`.
fn requested(
    root: &Path,
    commit: &str,
    (first, second): (&Path, &Path),
    (credentials, keys): (Option<&Path>, &Path),
    exchange: &Path,
) -> Outcome {
    fs::create_dir_all(exchange).expect("made");
    let signer = credentials.map(|credentials| signer(exchange.to_owned(), credentials.to_owned()));
    let outcome = request(&Asked {
        root,
        keys,
        revision: commit,
        first,
        second,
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

#[test]
fn a_release_both_builders_agree_on_is_signed_by_both_halves_over_the_bytes_compared() {
    // Specification, decision 0115 §2: compared, attested, signed on
    // equality alone; each signature verified by its public half (an
    // oracle: openssl, apart from the signer's own check).
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let listed = entries(&[(PACKAGE, A), (BILL, B)]);
    let first = builder(directory.path(), "atomos-build4", &commit, &listed);
    let second = builder(directory.path(), "router", &commit, &listed);
    let (credentials, keys) = key(directory.path(), "release");
    let exchange = directory.path().join("exchange");
    let outcome = requested(
        &root,
        &commit,
        (&first, &second),
        (Some(&credentials), &keys),
        &exchange,
    );
    let Outcome::Signed(answer) = outcome else {
        panic!("not signed: {outcome:?}");
    };
    assert_eq!(answer, exchange.join(ANSWER));
    let signed = answer.join(SUMS);
    assert_eq!(
        fs::read(&signed).expect("read"),
        fs::read(first.join(SUMS)).expect("read")
    );
    // CHECKS.txt (the coordinator's ruling (c)): the commit, both builders,
    // the stage-3 run, and each statement, published beside it, by the
    // SHA-256 sha256sum gives of the file published -- an oracle of its own.
    let checks = fs::read_to_string(answer.join(CHECKS)).expect("CHECKS.txt");
    for (host, said) in [("atomos-build4", &first), ("router", &second)] {
        let published = answer.join(format!("provenance.{host}.json"));
        assert_eq!(
            fs::read_to_string(&published).expect("published"),
            fs::read_to_string(said.join("provenance.json")).expect("written")
        );
        let summed = succeeded(
            "sha256sum",
            &[&published.display().to_string()],
            directory.path(),
        );
        assert!(
            checks.contains(&format!(
                "  Its statement: provenance.{host}.json, SHA-256 {}\n",
                &summed[..64]
            )),
            "{checks}"
        );
        assert!(
            checks.contains(&format!("urn:atomos:builder:{host}")),
            "{checks}"
        );
    }
    assert!(checks.starts_with(&format!("atomos 0.1.0-nightly.20261222, commit {commit}\n")));
    assert!(
        checks.contains(&format!("stage-3 run {RUN} tested")),
        "{checks}"
    );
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
fn a_commit_whose_release_set_is_no_root_of_the_epoch_generator_is_held_though_both_agree() {
    // Partition of the precondition: no file, a file with no release root.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let listed = entries(&[(PACKAGE, A)]);
    let (credentials, keys) = key(directory.path(), "release");
    for (name, features) in [
        ("none", None),
        (
            "rootless",
            Some("inputs\tabc\nworkspace\tserde 1.0.0\tstd\n"),
        ),
    ] {
        let place = directory.path().join(name);
        fs::create_dir_all(&place).expect("made");
        let (root, commit) = repository(&place, features);
        let first = builder(&place, "atomos-build4", &commit, &listed);
        let second = builder(&place, "router", &commit, &listed);
        let exchange = place.join("exchange");
        let outcome = requested(&root, &commit, (&first, &second), (None, &keys), &exchange);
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
fn a_commit_that_still_ships_a_makeshift_is_held_though_both_agree() {
    // Partition of the list: a member, a list that does not read, a list
    // the commit does not hold.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let listed = entries(&[(PACKAGE, A)]);
    let (_, keys) = key(directory.path(), "release");
    for (name, list) in [
        (
            "member",
            "pub enum Makeshift {\n    /// A shell.\n    Pools,\n}\nimpl Makeshift {\n    pub const \
             fn record(self) -> Record {\n        match self {\n            Self::Pools => \
             POOLS,\n        }\n    }\n}\nconst POOLS: Record = Record {\n    places: \
             &[\"etc/a\"],\n    kinds: &[Kind::Script],\n    what: \"a\",\n    carriers: \
             &[\"01-a\"],\n};\n",
        ),
        ("unread", "pub enum Other {}\n"),
        ("missing", ""),
    ] {
        let place = directory.path().join(name);
        fs::create_dir_all(&place).expect("made");
        let (root, _) = repository(&place, Some(ROOTED));
        if list.is_empty() {
            succeeded("git", &["rm", "--quiet", MAKESHIFTS], &root);
        } else {
            listed_makeshifts(&root, list);
        }
        succeeded(
            "git",
            &["commit", "--quiet", "--all", "--message", "a list"],
            &root,
        );
        let commit = succeeded("git", &["rev-parse", "HEAD"], &root);
        let first = builder(&place, "atomos-build4", &commit, &listed);
        let second = builder(&place, "router", &commit, &listed);
        let exchange = place.join("exchange");
        let outcome = requested(&root, &commit, (&first, &second), (None, &keys), &exchange);
        let held = match name {
            "member" => matches!(&outcome, Outcome::Held(held) if *held == Held::Makeshifts {
                commit: commit.clone(),
                count: 1,
                names: "Pools".to_owned(),
            }),
            "unread" => matches!(&outcome, Outcome::Held(held) if *held == Held::NoList {
                commit: commit.clone(),
                why: "it holds no `enum Makeshift`".to_owned(),
            }),
            _ => matches!(
                &outcome,
                Outcome::Held(Held::NoList { commit: held, why }) if *held == commit
                    && why.contains(MAKESHIFTS)
            ),
        };
        assert!(held, "{outcome:?}");
        assert!(!exchange.join(REQUEST).exists());
    }
}

#[test]
fn a_single_changed_byte_in_any_artefact_s_sum_is_refused_naming_that_artefact_with_its_evidence() {
    // Metamorphic, each artefact in turn; the refusal and diffoscope's
    // fate kept beside the exchange (decision 0115 §3).
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let names = [BILL, PACKAGE, "INSTALL.txt"];
    let listed = entries(&[(names[0], A), (names[1], A), (names[2], A)]);
    let first = builder(directory.path(), "atomos-build4", &commit, &listed);
    for (index, name) in names.iter().enumerate() {
        let mut changed = listed.clone();
        changed[index].digest = Digest::of_text(&format!("{}2", &A[..63])).expect("a digest");
        let place = directory.path().join(format!("changed-{index}"));
        let second = builder(&place, "router", &commit, &changed);
        let exchange = place.join("exchange");
        let outcome = requested(&root, &commit, (&first, &second), (None, &keys), &exchange);
        assert!(
            matches!(
                &outcome,
                Outcome::Refused(Refusal::Disagreement(Disagreement::Differs { name: differing, .. }))
                    if differing == name
            ),
            "{outcome:?}"
        );
        let kept = fs::read_to_string(exchange.join("evidence").join(&commit).join("refusal.txt"))
            .expect("kept");
        assert!(kept.starts_with(&format!("{name} differs: ")), "{kept}");
        assert!(
            kept.contains(&format!(
                "diffoscope's report on {name} is the release lane's, on the release VM, never made here"
            )),
            "{kept}"
        );
        assert!(!exchange.join(REQUEST).exists());
    }
}

#[test]
fn an_artefact_missing_or_extra_on_one_side_is_refused_naming_it_and_its_builder() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let both = entries(&[(BILL, A), (PACKAGE, B)]);
    let one = entries(&[(PACKAGE, B)]);
    for (index, (first, second, side)) in [(&both, &one, Side::First), (&one, &both, Side::Second)]
        .into_iter()
        .enumerate()
    {
        let place = directory.path().join(index.to_string());
        let first = builder(&place, "atomos-build4", &commit, first);
        let second = builder(&place, "router", &commit, second);
        let outcome = requested(
            &root,
            &commit,
            (&first, &second),
            (None, &keys),
            &place.join("exchange"),
        );
        assert!(
            matches!(
                &outcome,
                Outcome::Refused(Refusal::Disagreement(Disagreement::Alone { name, side: alone }))
                    if name == BILL && *alone == side
            ),
            "{outcome:?}"
        );
    }
}

#[test]
fn statements_that_do_not_attest_the_commit_or_name_one_builder_twice_are_refused() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let listed = entries(&[(PACKAGE, A)]);
    let first = builder(directory.path(), "atomos-build4", &commit, &listed);
    let other = "fedcba9876543210fedcba9876543210fedcba98";
    let elsewhere = builder(&directory.path().join("other"), "router", other, &listed);
    let itself = builder(
        &directory.path().join("itself"),
        "atomos-build4",
        &commit,
        &listed,
    );
    let outcome = requested(
        &root,
        &commit,
        (&first, &elsewhere),
        (None, &keys),
        &directory.path().join("x"),
    );
    assert!(
        matches!(
            &outcome,
            Outcome::Refused(Refusal::Unattested(Unattested::Commit {
                side: Side::Second,
                ..
            }))
        ),
        "{outcome:?}"
    );
    let outcome = requested(
        &root,
        &commit,
        (&first, &itself),
        (None, &keys),
        &directory.path().join("y"),
    );
    assert!(
        matches!(
            &outcome,
            Outcome::Refused(Refusal::Unattested(Unattested::OneBuilder { .. }))
        ),
        "{outcome:?}"
    );
    fs::write(itself.join("provenance.json"), "{}").expect("written");
    let outcome = requested(
        &root,
        &commit,
        (&first, &itself),
        (None, &keys),
        &directory.path().join("z"),
    );
    assert!(
        matches!(
            &outcome,
            Outcome::Refused(Refusal::Statement {
                side: Side::Second,
                ..
            })
        ),
        "{outcome:?}"
    );
    fs::remove_file(itself.join(SUMS)).expect("removed");
    let outcome = requested(
        &root,
        &commit,
        (&first, &itself),
        (None, &keys),
        &directory.path().join("w"),
    );
    assert!(
        matches!(&outcome, Outcome::Refused(Refusal::Unread { .. })),
        "{outcome:?}"
    );
}

#[test]
fn a_builder_s_file_beyond_the_longest_is_refused_unread() {
    // Boundary values of a file's length: at the bound it is read, and
    // refused as no list; one byte beyond it is refused unread.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let listed = entries(&[(PACKAGE, A)]);
    let first = builder(directory.path(), "atomos-build4", &commit, &listed);
    for (length, beyond, exchange) in [(LONGEST_FILE, false, "v"), (LONGEST_FILE + 1, true, "u")] {
        let length = usize::try_from(length).expect("a length");
        let long = builder(
            &directory.path().join(format!("long-{exchange}")),
            "router",
            &commit,
            &listed,
        );
        fs::write(long.join(SUMS), vec![b'a'; length]).expect("written");
        let outcome = requested(
            &root,
            &commit,
            (&first, &long),
            (None, &keys),
            &directory.path().join(exchange),
        );
        let refused = if beyond {
            matches!(&outcome, Outcome::Refused(Refusal::Oversized { path }) if path == &long.join(SUMS))
        } else {
            matches!(
                &outcome,
                Outcome::Refused(Refusal::Disagreement(Disagreement::Unread {
                    side: Side::Second,
                    ..
                }))
            )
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
    let first = builder(directory.path(), "atomos-build4", &commit, &listed);
    let second = builder(directory.path(), "router", &commit, &listed);
    let outcome = requested(
        &root,
        &commit,
        (&first, &second),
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

#[test]
fn a_lane_whose_signer_does_not_answer_is_refused_and_says_so() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let listed = entries(&[(PACKAGE, A)]);
    let first = builder(directory.path(), "atomos-build4", &commit, &listed);
    let second = builder(directory.path(), "router", &commit, &listed);
    let exchange = directory.path().join("exchange");
    let outcome = requested(&root, &commit, (&first, &second), (None, &keys), &exchange);
    assert!(
        matches!(outcome, Outcome::Refused(Refusal::Unanswered)),
        "{outcome:?}"
    );
    // The request waits there for the signer, whole, and in the group's
    // modes whatever the lane's mask: directories 2770, files 0660, for the
    // seam, another account of the group, to remove once it answered.
    assert_eq!(
        fs::read_to_string(exchange.join(REQUEST).join(COMMIT)).expect("read"),
        format!("{commit}\n")
    );
    let mode = |path: &Path| {
        std::os::unix::fs::PermissionsExt::mode(&fs::metadata(path).expect("there").permissions())
            & 0o7777
    };
    let request = exchange.join(REQUEST);
    for directory in [request.clone(), request.join(FIRST), request.join(SECOND)] {
        assert_eq!(mode(&directory), 0o2770, "{}", directory.display());
    }
    for file in [
        request.join(COMMIT),
        request.join(FIRST).join(SUMS),
        request.join(SECOND).join("provenance.json"),
    ] {
        assert_eq!(mode(&file), 0o660, "{}", file.display());
    }

    // State transition: a request the signer never took gives way to the
    // next lane's.
    fs::write(exchange.join(REQUEST).join(COMMIT), "stale\n").expect("written");
    let outcome = requested(&root, &commit, (&first, &second), (None, &keys), &exchange);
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
/// and each builder's list and statement.
fn handed(exchange: &Path, commit: &str, first: &[Entry], second: &[Entry]) {
    let request = exchange.join(REQUEST);
    fs::create_dir_all(&request).expect("made");
    fs::write(request.join(COMMIT), format!("{commit}\n")).expect("written");
    for (side, host, listed) in [(FIRST, "atomos-build4", first), (SECOND, "router", second)] {
        let made = builder(&request, host, commit, listed);
        moved(
            Name::path(&made),
            Name::path(&request.join(side)),
            Existing::Refused,
        )
        .expect("moved");
    }
}

#[test]
fn the_signer_compares_for_itself_and_signs_nothing_it_was_not_given_to_compare() {
    // State transitions of the seam: no request, a request refused for a
    // difference, for a commit that is none, for a half not opened.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, _) = key(directory.path(), "release");
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    assert!(matches!(sign(&exchange, &credentials), Ok(Answer::Nothing)));

    let refused = |exchange: &Path| {
        let answer = exchange.join(ANSWER);
        for document in [SUMS, CHECKS] {
            assert!(!answer.join(document).exists());
            for half in HALVES {
                assert!(
                    !answer
                        .join(format!("{document}.{}.sig", half.name))
                        .exists()
                );
            }
        }
        fs::read_to_string(answer.join(REFUSED)).expect("the refusal")
    };
    handed(
        &exchange,
        commit,
        &entries(&[(PACKAGE, A)]),
        &entries(&[(PACKAGE, B)]),
    );
    let answer = sign(&exchange, &credentials).expect("answered");
    assert!(
        matches!(answer, Answer::Refused(Refusal::Disagreement(_))),
        "{answer:?}"
    );
    assert!(refused(&exchange).starts_with(&format!("{PACKAGE} differs: ")));
    assert!(!exchange.join(REQUEST).exists());
    assert!(!exchange.join("signing").exists());

    // A file where the signer makes its answer's directory, left by
    // another account of the group, gives way to it.
    fs::write(exchange.join(format!("{ANSWER}.part")), "planted").expect("written");
    handed(
        &exchange,
        "main",
        &entries(&[(PACKAGE, A)]),
        &entries(&[(PACKAGE, A)]),
    );
    assert!(matches!(
        sign(&exchange, &credentials),
        Ok(Answer::Refused(Refusal::NoCommit))
    ));
    assert_eq!(refused(&exchange), "the request names no commit\n");

    let unopened = directory.path().join("unopened");
    fs::create_dir_all(&unopened).expect("made");
    handed(
        &exchange,
        commit,
        &entries(&[(PACKAGE, A)]),
        &entries(&[(PACKAGE, A)]),
    );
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
    let first = builder(directory.path(), "atomos-build4", &commit, &listed);
    let second = builder(directory.path(), "router", &commit, &listed);
    let exchange = directory.path().join("exchange");
    for (credentials, signed) in [
        (&credentials, true),
        (&unopened, false),
        (&credentials, true),
    ] {
        let outcome = requested(
            &root,
            &commit,
            (&first, &second),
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
    // same CHECKS.txt; metamorphic: one changed digest, commit or builder
    // writes nothing and signs nothing.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, _) = key(directory.path(), "release");
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let listed = entries(&[(PACKAGE, A)]);
    let checks = || {
        handed(&exchange, commit, &listed, &listed);
        let answer = sign(&exchange, &credentials).expect("answered");
        assert!(matches!(answer, Answer::Signed), "{answer:?}");
        fs::read(exchange.join(ANSWER).join(CHECKS)).expect("CHECKS.txt")
    };
    assert_eq!(checks(), checks());

    let statement = |side: &str| exchange.join(REQUEST).join(side).join("provenance.json");
    let changed = |side: &str, change: &dyn Fn(&mut Statement)| {
        let mut said =
            Statement::read(&fs::read_to_string(statement(side)).expect("read")).expect("read");
        change(&mut said);
        fs::write(statement(side), said.written()).expect("written");
    };
    let other = "fedcba9876543210fedcba9876543210fedcba98";
    for case in ["digest", "commit", "builder"] {
        handed(
            &exchange,
            commit,
            &listed,
            &if case == "digest" {
                entries(&[(PACKAGE, B)])
            } else {
                listed.clone()
            },
        );
        match case {
            "commit" => changed(SECOND, &|said| {
                said.predicate.build_definition.external_parameters.commit = other.to_owned();
            }),
            "builder" => changed(SECOND, &|said| {
                "urn:atomos:builder:atomos-build4"
                    .clone_into(&mut said.predicate.run_details.builder.id);
            }),
            _ => {}
        }
        let answer = sign(&exchange, &credentials).expect("answered");
        assert!(matches!(answer, Answer::Refused(_)), "{case}: {answer:?}");
        let written: Vec<String> = fs::read_dir(exchange.join(ANSWER))
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(written, [REFUSED], "{case}");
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
    fn what_the_signer_signs_is_exactly_the_list_both_builders_wrote(
        first in lists(),
        second in lists(),
        same in proptest::bool::ANY,
    ) {
        // Invariant: signed exactly where the two lists are the same
        // bytes, and then the signed bytes are those bytes.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (credentials, keys) = key(directory.path(), "release");
        let second = if same { first.clone() } else { second };
        let exchange = directory.path().join("exchange");
        handed(&exchange, "0123456789abcdef0123456789abcdef01234567", &first, &second);
        let answer = sign(&exchange, &credentials).expect("answered");
        let (first, second) = (
            listing(&first),
            listing(&second),
        );
        let signed = exchange.join(ANSWER).join(SUMS);
        if first == second {
            prop_assert!(matches!(answer, Answer::Signed), "{:?}", answer);
            prop_assert_eq!(fs::read(&signed).expect("read"), first);
            for half in HALVES {
                let signature = exchange.join(ANSWER).join(format!("{}.{}.sig", SUMS, half.name));
                let verified = verifies(&signed, &signature, &keys.join(half.public));
                prop_assert!(verified, "the {} signature does not verify", half.name);
            }
        } else {
            prop_assert!(matches!(answer, Answer::Refused(_)), "{:?}", answer);
            prop_assert!(!signed.exists());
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
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let listed = entries(&[(PACKAGE, A)]);
    let exchange = directory.path().join("exchange");
    handed(&exchange, commit, &listed, &listed);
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
    handed(&exchange, commit, &listed, &listed);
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
    // The signer's unit ends it when the lane stops waiting; a build's
    // unit a quarter hour after the build's own deadline.
    assert_eq!(
        values(&service, "TimeoutStartSec="),
        [format!("{}min", ANSWER_WITHIN.as_secs() / 60)]
    );
    let build = read("atomos-release-rebuild.service");
    assert_eq!(
        values(&build, "TimeoutStartSec="),
        [format!("{}min", WITHIN.as_secs() / 60 + 15)]
    );
    assert!(
        values(&build, "ExecStart=")[0]
            .ends_with(" release build --environment changed main %S/atomos-release/rebuilds"),
        "{build}"
    );
    // The evidence's unit: diffoscope's deadline and a quarter hour, and
    // the directory the rotation keeps a refused build for.
    let kept = read("atomos-release-evidence@.service");
    assert_eq!(
        values(&kept, "TimeoutStartSec="),
        [format!("{}min", evidence::WITHIN.as_secs() / 60 + 15)]
    );
    assert!(
        values(&kept, "ExecStart=")[0].ends_with(
            " release compare --evidence %S/atomos-release/builds/%i.evidence \
             %S/atomos-release/builds/%i %S/atomos-release/fetched/%i"
        ),
        "{kept}"
    );
    assert_eq!(values(&kept, "MemoryMax="), ["8G"]);
}

#[test]
fn a_signer_that_refuses_is_said_by_the_lane_and_an_answer_of_another_list_is_refused() {
    // The lane trusts no answer: the signer's refusal is said as its own,
    // and an answer that holds another list than the one agreed, or none,
    // is no signature.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (_, keys) = key(directory.path(), "release");
    let listed = entries(&[(PACKAGE, A)]);
    let first = builder(directory.path(), "atomos-build4", &commit, &listed);
    let second = builder(directory.path(), "router", &commit, &listed);
    let unopened = directory.path().join("unopened");
    fs::create_dir_all(&unopened).expect("made");
    let outcome = requested(
        &root,
        &commit,
        (&first, &second),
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
            first: &first,
            second: &second,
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
    succeeded("git", &["init", "--quiet", "--initial-branch=main"], &root);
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
        &atomos_output::Output::new(false),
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
            &atomos_output::Output::new(false),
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
