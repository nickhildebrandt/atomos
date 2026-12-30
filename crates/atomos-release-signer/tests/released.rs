// SPDX-License-Identifier: Apache-2.0

//! The owner's signing end to end (decision 0115 as amended on 2026-12-24,
//! 2026-12-28 and 2026-12-30; the owner, 2026-12-23 06:52, 2026-12-27 15:26
//! and 2026-12-29 11:42, D-20261223-0652-2, D-20261227-1526-9,
//! D-20261229-1147-8; Q-410): the lane on a publishing builder of the
//! test's own (`atomos_ci::release::lane`), the request copied from its
//! outbox to a place of the owner's and the answer copied back as he
//! copies them -- whole under a part's name, then moved to their own --
//! the signing command as he runs it, `atomos-release-signer sign`, as the
//! test's own account with a key file of the test's own -- never the
//! project's -- the lane taking the answer by the same program's `verify`
//! and laying the signed release out, and that directory served by a plain
//! static web server and checked by a client that knows the public half
//! alone. The seam's own refusals and the verifier's on forged answers are
//! held through the library.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_ci::process::Program;
use atomos_ci::release::held::FEATURES;
use atomos_ci::release::lane::{self, Asked, Outcome, PUBLIC_KEY, Refusal};
use atomos_cryptography::signature::{Namespace, PublicKey, SigningKey};
use atomos_release_record::checks::CHECKS;
use atomos_release_record::claims::{CLAIMS, Claims, HELD, Malformed};
use atomos_release_record::exchange::{
    ANSWER, BUILD, COMMIT, KIND, LONGEST_FILE, REQUEST, Request, Unreleased, part,
};
use atomos_release_record::provenance::{Made, STATEMENT_FILE, Side, Statement, Unattested};
use atomos_release_record::sums::{Digest, Entry, SUMS};
use atomos_release_signer::seam::{self, Answer, LOCKED, Refused};
use atomos_release_signer::verify::{self, Rejected};
use atomos_secret::Key;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{Strategy, prop, prop_assert, prop_assert_eq};
use proptest::proptest;

/// The account the tests run as: the owner, who signs.
fn me() -> u32 {
    atomos_syscall::process::geteuid().as_raw()
}

/// The program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-release-signer");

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
    succeeded("git", &["init", "--quiet", "--initial-branch=main"], &root);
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
    // The release VM's build writes the claims its tested run answered
    // beside its list and records them by their SHA-256 (`release build`):
    // here, a run that held every claim of the lock.
    let claims = release.then(|| locked().written().expect("written"));
    if let Some(claims) = &claims {
        fs::write(place.join(CLAIMS), claims).expect("written");
    }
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
            claims: claims.as_deref().map(Digest::of_content),
            host: host.to_owned(),
            invocation: "test".to_owned(),
            times: (
                jiff::Timestamp::from_second(1).expect("a second"),
                jiff::Timestamp::from_second(2).expect("a second"),
            ),
        },
        &sorted,
    );
    fs::write(place.join(STATEMENT_FILE), statement.written()).expect("written");
    place
}

/// The release VM's build of `commit`, in `directory`: what is signed.
fn release_build(directory: &Path, commit: &str, listed: &[Entry]) -> PathBuf {
    builder(directory, RELEASE_VM, commit, listed)
}

/// The statement of the build in `directory` changed by `change` and
/// written back as a builder writes one.
fn restated(directory: &Path, change: impl FnOnce(&mut Statement)) {
    let path = directory.join(STATEMENT_FILE);
    let mut said = Statement::read(&fs::read_to_string(&path).expect("read")).expect("a statement");
    change(&mut said);
    fs::write(path, said.written()).expect("written");
}

/// A release key of the test's own, made from the seed of `byte`: its seed
/// in a file of the test's account's alone (0600), as the owner keeps his,
/// and its public half as the repository keeps it (`release-key.pem`) in a
/// keys directory. The key's file, the keys directory and the key.
fn key(directory: &Path, name: &str, byte: u8) -> (PathBuf, PathBuf, SigningKey) {
    let file = directory.join(format!("{name}.key"));
    let keys = directory.join(format!("{name}-keys"));
    fs::create_dir_all(&keys).expect("made");
    fs::write(&file, [byte; 32]).expect("written");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("its mode");
    let signing = SigningKey::from_seed(&Key::new(Box::new([byte; 32]))).expect("a key");
    fs::write(
        keys.join(PUBLIC_KEY),
        signing.public().to_pem().expect("its PEM"),
    )
    .expect("written");
    (file, keys, signing)
}

/// The program run with `arguments` as the owner runs it, as the test's own
/// account: its status and what it said on its standard output and error.
fn signer(arguments: &[&OsStr]) -> (Option<i32>, Vec<u8>, String) {
    said(Run::new(PROGRAM).args(arguments))
}

/// The program run with `arguments` as root: the test's account mapped to
/// root in a user namespace of its own (`unshare --map-root-user`), with no
/// capability there (`setpriv` empties its bounding and inheritable sets).
fn as_root(arguments: &[&OsStr]) -> (Option<i32>, Vec<u8>, String) {
    said(
        Run::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "setpriv",
                "--bounding-set=-all",
                "--inh-caps=-all",
                PROGRAM,
            ])
            .args(arguments),
    )
}

/// What `run` came to: its status, its standard output and its standard
/// error.
fn said(run: Run) -> (Option<i32>, Vec<u8>, String) {
    let said = run
        .timeout(Timeout::Answer)
        .output()
        .expect("the program ran");
    (
        said.status.code(),
        said.stdout,
        String::from_utf8_lossy(&said.stderr).into_owned(),
    )
}

/// The claims of a run that held every claim of the screen lock
/// ([`LOCKED`]), as the request carries them: what a run that tested a
/// version which may be signed says (D-20261229-1348-3).
fn locked() -> Claims {
    LOCKED
        .iter()
        .fold(Claims::of(RUN), |claims, id| claims.with(id, HELD))
}

/// The claims `claims` -- a table's bytes -- laid in the build in `build`
/// and recorded by its statement, as the release VM's build writes and
/// records the claims its run answered: what the statement covers.
fn recorded(build: &Path, claims: &[u8]) {
    fs::write(build.join(CLAIMS), claims).expect("written");
    restated(build, |said| {
        let recorded = said
            .predicate
            .build_definition
            .resolved_dependencies
            .iter_mut()
            .find(|dependency| dependency.name.as_deref() == Some(CLAIMS))
            .expect("the claims recorded");
        recorded.digest.sha256 = Some(Digest::of_content(claims).as_str().to_owned());
    });
}

/// Every directory under `directory`, itself among them, given 0755 and
/// every file 0644, whatever mask they were made under: the owner's alone
/// to write, as a request he copied is.
fn tidied(directory: &Path) {
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).expect("its mode");
    for entry in fs::read_dir(directory).expect("read") {
        let entry = entry.expect("an entry");
        if entry.file_type().expect("its type").is_dir() {
            tidied(&entry.path());
        } else {
            fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o644)).expect("its mode");
        }
    }
}

/// The publishing builder's outbox in `directory`.
fn outbox_at(directory: &Path) -> PathBuf {
    let outbox = directory.join("builder-outbox");
    fs::create_dir_all(&outbox).expect("made");
    outbox
}

/// The directory `from` carried as the owner carries it to the directory
/// `into` names: copied whole under its part's name beside `into`, then
/// moved to `into` (docs/releases.md, "Signing a release"), so that its
/// reader never sees half of it. A request or an answer holds files and
/// one directory of files.
fn carried(from: &Path, into: &Path) {
    let staged = into.with_file_name(part(&into.file_name().expect("a name").to_string_lossy()));
    copied(from, &staged);
    moved(Name::path(&staged), Name::path(into), Existing::Refused).expect("moved into place");
}

/// The directory `from` copied to `to`, its files and directories below it.
fn copied(from: &Path, to: &Path) {
    fs::create_dir(to).expect("made");
    for entry in fs::read_dir(from).expect("read") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("its type").is_dir() {
            copied(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copied");
        }
    }
    tidied(to);
}

/// A run of the lane on `commit`'s build `build`, its outbox `outbox`, its
/// answers taken by the signer's `verify` with the public half in `keys`.
fn lane_run(root: &Path, (commit, build): (&str, &Path), outbox: &Path, keys: &Path) -> Outcome {
    lane::request(&Asked {
        root,
        keys,
        revision: commit,
        build,
        outbox,
        verifier: Program::new(PROGRAM),
    })
    .expect("the outbox is writable")
}

/// The signing command run as the owner runs it, on the request in
/// `request` with the key in `key_file`: its status and what it said.
fn signed_by(request: &Path, key_file: &Path) -> (Option<i32>, String) {
    let (status, _, errors) = signer(&[
        OsStr::new("sign"),
        request.as_os_str(),
        key_file.as_os_str(),
    ]);
    (status, errors)
}

/// The lane's request in `outbox` copied to the owner's place `place` as he
/// copies it -- the claims its build recorded carried in it by the lane:
/// the request there.
fn copied_to_the_owner(outbox: &Path, place: &Path) -> PathBuf {
    fs::create_dir_all(place).expect("made");
    let request = place.join(REQUEST);
    carried(&outbox.join(REQUEST), &request);
    tidied(place);
    request
}

/// The whole way of a release's signature: the lane asks, the owner copies
/// the request to his own computer, signs it there by his command, copies
/// the answer back, and the lane takes it. What the lane's second run came
/// to, and the outbox.
fn signed_end_to_end(
    root: &Path,
    (commit, build): (&str, &Path),
    (key_file, keys): (&Path, &Path),
    place: &Path,
) -> (Outcome, PathBuf) {
    let outbox = outbox_at(place);
    let asked = lane_run(root, (commit, build), &outbox, keys);
    assert!(
        matches!(&asked, Outcome::Requested(request) if *request == outbox.join(REQUEST)),
        "{asked:?}"
    );
    // Asked again before the owner came: it waits, as long as it takes.
    let again = lane_run(root, (commit, build), &outbox, keys);
    assert!(
        matches!(&again, Outcome::Waiting(request) if *request == outbox.join(REQUEST)),
        "{again:?}"
    );
    let owner = place.join("owner");
    let request = copied_to_the_owner(&outbox, &owner);
    let (status, errors) = signed_by(&request, key_file);
    assert!(matches!(status, Some(0 | 1)), "{status:?}: {errors}");
    if owner.join(ANSWER).exists() {
        carried(&owner.join(ANSWER), &outbox.join(ANSWER));
    }
    (lane_run(root, (commit, build), &outbox, keys), outbox)
}

/// SHA-256 of the file at `path`, by the driver's one (held to FIPS
/// 180-4's vectors in its own tests), as a list writes it.
fn sha256(path: &Path) -> String {
    atomos_ci::digest::of_file(path).expect("read")
}

/// The release VM's build of `commit` in `directory`, its artefacts the
/// files `files` -- each a name and its bytes -- listed by their SHA-256
/// ([`sha256`]): a build whose list names what it holds, which
/// the lane lays out once it is signed. The build's directory and its
/// list's entries.
fn release_build_of(
    directory: &Path,
    commit: &str,
    files: &[(&str, &[u8])],
) -> (PathBuf, Vec<Entry>) {
    let place = directory.join(RELEASE_VM);
    fs::create_dir_all(&place).expect("made");
    let listed: Vec<Entry> = files
        .iter()
        .map(|(name, bytes)| {
            let path = place.join(name);
            fs::write(&path, bytes).expect("written");
            Entry {
                name: (*name).to_owned(),
                digest: Digest::of_text(&sha256(&path)).expect("a digest"),
            }
        })
        .collect();
    (release_build(directory, commit, &listed), listed)
}

/// The artefacts of the tests' signed releases: a package and its bill.
const ARTEFACTS: [(&str, &[u8]); 2] = [
    (PACKAGE, b"the package's bytes\n"),
    (BILL, b"{\"bomFormat\": \"CycloneDX\"}\n"),
];

/// The mode of `path`'s permissions.
fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("there").permissions().mode() & 0o7777
}

/// Verifies: REQ-SIGN-206, REQ-SIGN-205, REQ-SIGN-229, REQ-SIGN-218,
/// REQ-SIGN-161. Technique: state transition, end to end. Oracle:
/// the SHA-256 of each file read back and the composite's verification
/// under each namespace.
#[test]
fn a_release_build_that_attests_its_commit_is_signed_end_to_end_and_laid_out_whole() {
    // Specification (decision 0115 as amended 2026-12-28 and 2026-12-30;
    // D-20261229-1147-8; Q-410; the composite's forms, decision 0353): the
    // one build asked for by the lane, the request copied to the owner's
    // computer, signed by his command, the answer copied back, taken by the
    // lane and the release laid out whole for the web space. Oracles: the
    // SHA-256 of each file read back, for the statement's sum in CHECKS.txt
    // and for each artefact laid out, and the composite's own verification
    // under each namespace -- the list's signature verifies as a list's and
    // not as CHECKS.txt's, and the other way round.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, listed) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (key_file, keys, signing) = key(directory.path(), "release", 7);
    let way = directory.path().join("way");
    let (outcome, outbox) = signed_end_to_end(&root, (&commit, &build), (&key_file, &keys), &way);
    let Outcome::Signed(release) = outcome else {
        panic!("not signed: {outcome:?}");
    };
    assert_eq!(release, outbox.join(lane::RELEASE));
    // On the owner's computer: the request he copied and the answer beside
    // it, nothing else; the answer everyone's to read, as he copies it.
    let owner = way.join("owner");
    assert_eq!(names_in(&owner), [ANSWER, REQUEST]);
    assert_eq!(mode(&owner.join(ANSWER)), 0o755);
    for name in names_in(&owner.join(ANSWER)) {
        assert_eq!(mode(&owner.join(ANSWER).join(&name)), 0o644, "{name}");
    }
    let published = format!("provenance.{RELEASE_VM}.json");
    assert_eq!(
        names_in(&release),
        [
            "CHECKS.txt",
            "CHECKS.txt.sig",
            "SHA256SUMS",
            "SHA256SUMS.sig",
            BILL,
            PACKAGE,
            published.as_str(),
        ]
    );
    // What the web space serves is everyone's to read and the lane's alone
    // to write; the request, answered, is gone; the answer stays the
    // outbox's record until the next request.
    assert_eq!(mode(&release), 0o755);
    for name in names_in(&release) {
        assert_eq!(mode(&release.join(&name)), 0o644, "{name}");
    }
    assert!(!outbox.join(REQUEST).exists());
    assert!(outbox.join(ANSWER).is_dir());
    assert!(!outbox.join(part(lane::RELEASE)).exists());
    for entry in &listed {
        assert_eq!(
            sha256(&release.join(&entry.name)),
            entry.digest.as_str(),
            "{}",
            entry.name
        );
    }
    assert_eq!(
        fs::read(release.join(SUMS)).expect("read"),
        fs::read(build.join(SUMS)).expect("read")
    );
    let checks = fs::read_to_string(release.join(CHECKS)).expect("CHECKS.txt");
    let statement = release.join(&published);
    assert_eq!(
        fs::read_to_string(&statement).expect("published"),
        fs::read_to_string(build.join(STATEMENT_FILE)).expect("written")
    );
    assert!(
        checks.contains(&format!(
            "  Its statement: {published}, SHA-256 {}\n",
            sha256(&statement)
        )),
        "{checks}"
    );
    assert!(
        checks.contains(&format!(
            "Built and tested: urn:atomos:builder:{RELEASE_VM}, which packaged the programs\n\
             stage-3 run {RUN} tested.\n"
        )),
        "{checks}"
    );
    assert!(checks.starts_with(&format!("atomos {VERSION}, commit {commit}\n")));
    assert!(checks.ends_with(&String::from_utf8(listing(&listed)).expect("text")));
    let public = signing.public();
    for (name, own, other) in [
        (SUMS, Namespace::ReleaseSums, Namespace::ReleaseChecks),
        (CHECKS, Namespace::ReleaseChecks, Namespace::ReleaseSums),
    ] {
        let bytes = fs::read(release.join(name)).expect("read");
        let signature = fs::read(release.join(format!("{name}.sig"))).expect("read");
        assert!(public.verify(own, &bytes, &signature), "{name}");
        assert!(
            !public.verify(other, &bytes, &signature),
            "{name} under another namespace"
        );
    }
    // Asked again, the same answer lays the same release out again: a run
    // after the laying finds nothing changed.
    let before: Vec<Vec<u8>> = names_in(&release)
        .iter()
        .map(|name| fs::read(release.join(name)).expect("read"))
        .collect();
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Signed(_)
    ));
    let after: Vec<Vec<u8>> = names_in(&release)
        .iter()
        .map(|name| fs::read(release.join(name)).expect("read"))
        .collect();
    assert_eq!(before, after);
}

/// `name` fetched from `served` by a plain client, `curl`, as a machine
/// takes a file from ordinary web space: its bytes.
fn fetched(served: &atomos_testkit::served::Served, name: &str) -> Vec<u8> {
    let said = Run::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "60",
            &format!("{}/{name}", served.root()),
        ])
        .timeout(Timeout::Answer)
        .output()
        .expect("curl ran");
    assert!(
        said.status.success(),
        "{name}: {}",
        String::from_utf8_lossy(&said.stderr)
    );
    said.stdout
}

/// The shell blocks of docs/releases.md's section "Checking a release",
/// each as the page writes it, in their order.
fn the_page_s_checks() -> Vec<String> {
    let page =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/releases.md"))
            .expect("the releases page");
    let section = page
        .split_once("\n## Checking a release\n")
        .and_then(|(_, rest)| rest.split("\n## ").next())
        .expect("the section");
    let mut blocks = Vec::new();
    let mut lines = section.lines();
    while let Some(line) = lines.next() {
        if line.trim() == "```sh" {
            let block: Vec<&str> = lines
                .by_ref()
                .take_while(|line| line.trim() != "```")
                .map(str::trim_start)
                .collect();
            blocks.push(block.join("\n"));
        }
    }
    blocks
}

/// `script` run by `sh -e` in `directory`: whether it succeeded, and what it
/// said on its standard output.
fn shell(directory: &Path, script: &str) -> (bool, String) {
    let said = Run::new("sh")
        .args(["-e", "-c", script])
        .current_dir(directory)
        .timeout(Timeout::Answer)
        .output()
        .expect("sh ran");
    (
        said.status.success(),
        String::from_utf8_lossy(&said.stdout).into_owned(),
    )
}

/// Verifies: REQ-SIGN-218, REQ-SIGN-206. Technique: end to end, scenario;
/// a breaker. Oracle: the page's own commands as it writes them, run by
/// OpenSSL and coreutils: the fingerprint the key's DER sums to, and each
/// half of each signature verified -- and a list changed by one byte not.
#[test]
fn a_downloaded_release_is_checked_by_the_page_s_own_openssl_commands() {
    // Scenario (Q-410, docs/releases.md "Checking a release"): a user with
    // OpenSSL 3.5 and coreutils alone, in a directory holding the laid-out
    // release and the public half, runs the page's blocks in order; then
    // the same for CHECKS.txt as the page says to change them.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, _) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (key_file, keys, signing) = key(directory.path(), "release", 7);
    let (outcome, _) = signed_end_to_end(
        &root,
        (&commit, &build),
        (&key_file, &keys),
        &directory.path().join("way"),
    );
    let Outcome::Signed(release) = outcome else {
        panic!("not signed: {outcome:?}");
    };
    let blocks = the_page_s_checks();
    assert_eq!(blocks.len(), 5, "{blocks:?}");
    let checked = |name: &str, change: &dyn Fn(&str) -> String| {
        let download = directory.path().join(name);
        copied(&release, &download);
        fs::copy(keys.join(PUBLIC_KEY), download.join("release-key.pem")).expect("copied");
        let mut said = String::new();
        for block in &blocks {
            let (succeeded, out) = shell(&download, &change(block));
            said.push_str(&out);
            if !succeeded {
                return (false, said, download);
            }
        }
        (true, said, download)
    };
    let (verified, said, _) = checked("sums", &str::to_owned);
    assert!(verified, "{said}");
    assert!(
        said.contains(&format!("{} *key.der", signing.public().fingerprint())),
        "the fingerprint: {said}"
    );
    assert!(said.contains("Signature Verified Successfully"), "{said}");
    assert!(said.contains("Verified OK"), "{said}");
    // CHECKS.txt, as the page says: its file in place of the list's in
    // steps 3 to 5, and its context, 24 bytes long.
    let for_checks = |block: &str| {
        block.replace("SHA256SUMS", "CHECKS.txt").replace(
            "printf '\\026%s' atomos/release-sums/v1",
            "printf '\\030%s' atomos/release-checks/v1",
        )
    };
    let (verified, said, _) = checked("checks", &for_checks);
    assert!(verified, "{said}");
    assert!(said.contains("Verified OK"), "{said}");
    // A breaker: the list changed by one byte fails the check.
    let broken = directory.path().join("broken");
    let (verified, said, download) = checked("broken", &|block: &str| {
        if block.contains("head -c 4627 SHA256SUMS.sig") {
            format!("printf x >> SHA256SUMS\n{block}")
        } else {
            block.to_owned()
        }
    });
    assert!(!verified, "{said}");
    assert_eq!(download, broken);
}

/// Verifies: REQ-SIGN-218, REQ-SIGN-206. Technique: end to end, scenario.
/// Oracle: the one check of a published release (`verify::signed`) with
/// the published public half alone, and the SHA-256 of each file fetched.
#[test]
fn a_laid_out_release_is_taken_whole_from_a_plain_static_web_server_by_its_public_half_alone() {
    // Scenario (D-20261227-1526-9: plain files on ordinary web space, no
    // program of atomos's there): the laid-out directory, copied as it is,
    // served by a plain static file server that knows nothing of releases;
    // a client that knows only the server's address and the release key's
    // public half fetches the list, its signature, CHECKS.txt and its
    // signature, the statement and every artefact the list names, and
    // takes the release only where each signature verifies under its own
    // namespace and each artefact is the one the signed list names. The
    // same client refuses the same release where one artefact on the web
    // space is another's.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, _) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (key_file, keys, signing) = key(directory.path(), "release", 7);
    let (outcome, _) = signed_end_to_end(
        &root,
        (&commit, &build),
        (&key_file, &keys),
        &directory.path().join("way"),
    );
    let Outcome::Signed(release) = outcome else {
        panic!("not signed: {outcome:?}");
    };
    let web = directory.path().join("web-space").join(VERSION);
    fs::create_dir_all(web.parent().expect("the web space")).expect("made");
    copied(&release, &web);
    let served = atomos_testkit::served::Served::start(&web);
    let public = PublicKey::read_pem(&fs::read(keys.join(PUBLIC_KEY)).expect("the public half"))
        .expect("a public half");
    assert_eq!(public.fingerprint(), signing.public().fingerprint());
    // The client: every file beside the artefacts fetched into a
    // directory of its own, the release read from the fetched list and
    // statement and held to the commit the statement names, checked by the
    // one check of a published release's files and signatures
    // (`verify::signed`); then every artefact the list names fetched and
    // held to its sum there.
    let taken = |served: &atomos_testkit::served::Served| -> Result<Vec<String>, String> {
        let place = directory.path().join("fetched");
        if place.exists() {
            fs::remove_dir_all(&place).expect("removed");
        }
        fs::create_dir_all(&place).expect("made");
        let statement_file = format!("provenance.{RELEASE_VM}.json");
        for name in [
            SUMS.to_owned(),
            format!("{SUMS}.sig"),
            CHECKS.to_owned(),
            format!("{CHECKS}.sig"),
            statement_file.clone(),
        ] {
            fs::write(place.join(&name), fetched(served, &name)).expect("written");
        }
        let list = fs::read(place.join(SUMS)).expect("read");
        let sums = atomos_release_record::sums::Sums::read(&list).map_err(|_| "a list")?;
        let statement = atomos_release_record::provenance::Statement::read(
            &fs::read_to_string(place.join(&statement_file)).expect("read"),
        )
        .map_err(|_| "a statement")?;
        let commit = statement.commit().to_owned();
        let release = atomos_release_record::provenance::released(sums, statement, &commit)
            .map_err(|unattested| atomos_error::said(&unattested))?;
        atomos_release_signer::verify::signed(&place, &release, &public)
            .map_err(|rejected| atomos_error::said(&rejected))?;
        let mut taken = Vec::new();
        for entry in release.entries() {
            let bytes = fetched(served, &entry.name);
            fs::write(place.join(&entry.name), &bytes).expect("written");
            if sha256(&place.join(&entry.name)) != entry.digest.as_str() {
                return Err(entry.name.clone());
            }
            taken.push(entry.name.clone());
        }
        Ok(taken)
    };
    assert_eq!(
        taken(&served),
        Ok(vec![BILL.to_owned(), PACKAGE.to_owned()])
    );
    assert!(served.fetched(SUMS) >= 1);
    // One artefact on the web space replaced by another's bytes: the list
    // and its signature still verify, and the artefact is refused by name.
    fs::write(web.join(PACKAGE), b"another package\n").expect("replaced");
    assert_eq!(taken(&served), Err(PACKAGE.to_owned()));
    // CHECKS.txt's signature on the web space replaced by the list's: the
    // one check refuses it, each signature bound to its own file.
    fs::copy(
        web.join(format!("{SUMS}.sig")),
        web.join(format!("{CHECKS}.sig")),
    )
    .expect("copied");
    let why = taken(&served).expect_err("refused");
    assert!(why.contains("CHECKS.txt"), "{why}");
}

/// Verifies: REQ-SIGN-205, REQ-SIGN-218. Technique: fault injection. Oracle:
/// the signed list, as a user checks the artefacts against it.
#[test]
fn an_artefact_changed_after_its_request_is_refused_and_nothing_is_laid_out() {
    // Fault injection: the request asked about the build as it was; the
    // package in the build's directory changed before the answer came back.
    // The answer verifies -- it signs the list the request carried -- and
    // the lane lays nothing out, naming the copies' sums.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, _) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (key_file, keys, _) = key(directory.path(), "release", 7);
    let place = directory.path().join("way");
    let outbox = outbox_at(&place);
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Requested(_)
    ));
    let request = copied_to_the_owner(&outbox, &place.join("owner"));
    let (status, errors) = signed_by(&request, &key_file);
    assert_eq!(status, Some(0), "{errors}");
    carried(&place.join("owner").join(ANSWER), &outbox.join(ANSWER));
    fs::write(build.join(PACKAGE), b"another package\n").expect("changed");
    let outcome = lane_run(&root, (&commit, &build), &outbox, &keys);
    assert!(
        matches!(&outcome, Outcome::Refused(Refusal::Altered { said }) if said.contains(PACKAGE)),
        "{outcome:?}"
    );
    assert!(!outbox.join(lane::RELEASE).exists());
    assert!(!outbox.join(part(lane::RELEASE)).exists());
    assert!(outbox.join(REQUEST).is_dir());
}

/// Verifies: REQ-SIGN-205. Technique: fault injection. Oracle: the composite's
/// verification by the published public half.
#[test]
fn a_signature_by_a_key_that_is_not_the_project_s_is_refused_by_the_lane() {
    // The owner signs with another key than the public half the repository
    // keeps: signed, copied back, and refused by the lane's verifier as no
    // release, naming the list's signature.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, _) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (held, _, _) = key(directory.path(), "held", 7);
    let (_, published, _) = key(directory.path(), "published", 8);
    let (outcome, outbox) = signed_end_to_end(
        &root,
        (&commit, &build),
        (&held, &published),
        &directory.path().join("way"),
    );
    assert!(
        matches!(&outcome, Outcome::Refused(Refusal::Rejected(said))
            if said == "the signature of SHA256SUMS does not verify with the release key's public half"),
        "{outcome:?}"
    );
    assert!(!outbox.join(lane::RELEASE).exists());
}

/// Verifies: REQ-SIGN-229, REQ-SIGN-160. Technique: state transition.
/// Oracle: the seam's protocol: a refusal writes nothing; the request
/// copied again is signed.
#[test]
fn a_request_changed_on_its_way_is_refused_with_nothing_written_and_signed_once_copied_again() {
    // State transitions of one request's way: the owner's copy changed on
    // its way (its list not the one its statement attests) -> the command
    // refuses, saying why, writes nothing, and the lane waits; the request
    // copied again from the outbox -> signed, copied back, laid out.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, _) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (key_file, keys, _) = key(directory.path(), "release", 7);
    let place = directory.path().join("way");
    let outbox = outbox_at(&place);
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Requested(_)
    ));
    let owner = place.join("owner");
    let request = copied_to_the_owner(&outbox, &owner);
    fs::write(
        request.join(BUILD).join(SUMS),
        listing(&entries(&[(PACKAGE, B)])),
    )
    .expect("written");
    let (status, errors) = signed_by(&request, &key_file);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains(
            "refused, nothing signed: the release build's statement is not about exactly the artefacts of its list"
        ),
        "{errors}"
    );
    assert_eq!(names_in(&owner), [REQUEST], "nothing written");
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Waiting(_)
    ));
    fs::remove_dir_all(&request).expect("removed by the owner");
    let request = copied_to_the_owner(&outbox, &owner);
    let (status, errors) = signed_by(&request, &key_file);
    assert_eq!(status, Some(0), "{errors}");
    carried(&owner.join(ANSWER), &outbox.join(ANSWER));
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Signed(_)
    ));
}

/// A request in the directory `place`, made as the lane writes one and the
/// owner copies it: `commit`, and the release VM's build of `listed` with
/// the claims of a run that held every claim of the lock, which its
/// statement records. Its build's directory, for a test to change.
fn handed(place: &Path, commit: &str, listed: &[Entry]) -> PathBuf {
    let request = place.join(REQUEST);
    fs::create_dir_all(&request).expect("made");
    fs::write(request.join(KIND), format!("{}\n", Request::SIGN_RELEASE)).expect("written");
    fs::write(request.join(COMMIT), format!("{commit}\n")).expect("written");
    let made = release_build(&request, commit, listed);
    moved(
        Name::path(&made),
        Name::path(&request.join(BUILD)),
        Existing::Refused,
    )
    .expect("moved");
    tidied(place);
    request.join(BUILD)
}

/// The request in `place` signed by the seam with `key`, which must
/// refuse it: why, and that nothing beside the request was written.
fn refused_in(place: &Path, key: &SigningKey) -> Refused {
    let answer = seam::sign(&place.join(REQUEST), key, me()).expect("answered");
    let Answer::Refused(refused) = answer else {
        panic!("signed: {answer:?}");
    };
    assert_eq!(names_in(place), [REQUEST], "nothing written: {refused:?}");
    refused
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

/// Verifies: REQ-SIGN-160, REQ-SIGN-229, REQ-SIGN-216. Technique:
/// partition -- each file of a request missing, out of its form, and of
/// another commit. Oracle: the exchange module's protocol: refused with
/// nothing signed and nothing written.
#[test]
fn the_command_checks_for_itself_and_signs_nothing_it_was_not_given_to_check() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (_, _, signing) = key(directory.path(), "release", 7);
    let listed = entries(&[(PACKAGE, A)]);
    // No request where it is named.
    let empty = directory.path().join("empty");
    fs::create_dir_all(&empty).expect("made");
    tidied(&empty);
    assert!(matches!(
        seam::sign(&empty.join(REQUEST), &signing, me()),
        Ok(Answer::Refused(Refused::Unreleased(
            Unreleased::Unread { .. }
        )))
    ));
    assert_eq!(names_in(&empty), Vec::<String>::new());
    // Each file of a request missing.
    for missing in [
        KIND.to_owned(),
        COMMIT.to_owned(),
        format!("{BUILD}/{SUMS}"),
        format!("{BUILD}/{STATEMENT_FILE}"),
        format!("{BUILD}/{CLAIMS}"),
    ] {
        let place = directory
            .path()
            .join(format!("without-{}", missing.replace('/', "-")));
        handed(&place, NAMED, &listed);
        fs::remove_file(place.join(REQUEST).join(&missing)).expect("removed");
        let refused = refused_in(&place, &signing);
        assert!(
            matches!(&refused, Refused::Unreleased(Unreleased::Unread { path, .. }) if path.ends_with(&missing)),
            "{missing}: {refused:?}"
        );
    }
    // Each out of its form.
    let malformed = |name: &str, change: &dyn Fn(&Path)| {
        let place = directory.path().join(name);
        handed(&place, NAMED, &listed);
        change(&place.join(REQUEST));
        refused_in(&place, &signing)
    };
    assert!(matches!(
        malformed("kind", &|request| fs::write(
            request.join(KIND),
            "sign-index\n"
        )
        .expect("written")),
        Refused::Unreleased(Unreleased::Unasked { .. })
    ));
    assert!(matches!(
        malformed("commit", &|request| fs::write(
            request.join(COMMIT),
            "main\n"
        )
        .expect("written")),
        Refused::Unreleased(Unreleased::NoCommit)
    ));
    assert!(matches!(
        malformed("list", &|request| fs::write(
            request.join(BUILD).join(SUMS),
            ""
        )
        .expect("written")),
        Refused::Unreleased(Unreleased::List { .. })
    ));
    assert!(matches!(
        malformed("statement", &|request| {
            fs::write(request.join(BUILD).join(STATEMENT_FILE), "no statement\n").expect("written");
        }),
        Refused::Unreleased(Unreleased::Statement { line: 1, .. })
    ));
    assert!(matches!(
        malformed("oversized", &|request| {
            let longest = usize::try_from(LONGEST_FILE).expect("a length");
            fs::write(request.join(COMMIT), vec![b'a'; longest + 1]).expect("written");
        }),
        Refused::Unreleased(Unreleased::Oversized { .. })
    ));
}

/// Verifies: REQ-SIGN-160, REQ-SIGN-229, REQ-SIGN-231. Technique: partition
/// -- a request of another commit than its build: the list not the one its
/// statement attests, and a statement of another commit than the request
/// names; claims not the ones the statement records: written by hand beside
/// the build, a statement that records none; and recorded claims out of
/// their form: a line without its verdict, claims without the run that
/// tested them. Oracle: the statement's checks (`provenance::released`),
/// the claims its statement records and the claims' form: refused with
/// nothing signed and nothing written.
#[test]
fn a_request_of_another_commit_or_with_claims_out_of_form_is_refused_with_nothing_written() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (_, _, signing) = key(directory.path(), "release", 7);
    let listed = entries(&[(PACKAGE, A)]);
    let malformed = |name: &str, change: &dyn Fn(&Path)| {
        let place = directory.path().join(name);
        handed(&place, NAMED, &listed);
        change(&place.join(REQUEST));
        refused_in(&place, &signing)
    };
    assert!(matches!(
        malformed("another-list", &|request| {
            fs::write(
                request.join(BUILD).join(SUMS),
                listing(&entries(&[(PACKAGE, B)])),
            )
            .expect("written");
        }),
        Refused::Unreleased(Unreleased::Unattested(Unattested::Subjects {
            side: Side::Release
        }))
    ));
    // A breaker: claims written by hand beside the build, every claim of
    // the lock held and the run's name copied from the statement -- five
    // lines the release VM's build did not write.
    let by_hand = format!(
        "run\t{RUN}\n{}",
        LOCKED.map(|id| format!("{id}\tok\n")).concat()
    );
    let refused = malformed("claims by hand", &|request| {
        fs::write(request.join(BUILD).join(CLAIMS), &by_hand).expect("written");
    });
    assert!(
        matches!(&refused, Refused::Unreleased(Unreleased::Unmatched { found, .. })
            if *found == Digest::of_content(by_hand.as_bytes()).as_str()),
        "{refused:?}"
    );
    assert!(matches!(
        malformed("claims unrecorded", &|request| restated(
            &request.join(BUILD),
            |said| {
                said.predicate
                    .build_definition
                    .resolved_dependencies
                    .retain(|dependency| dependency.name.as_deref() != Some(CLAIMS));
            }
        )),
        Refused::Unreleased(Unreleased::Unrecorded)
    ));
    assert!(matches!(
        malformed("claims", &|request| recorded(
            &request.join(BUILD),
            b"run\tstage3-run-1\na ok\n"
        )),
        Refused::Unreleased(Unreleased::Claims(Malformed::Line { line: 2, .. }))
    ));
    assert!(matches!(
        malformed("claims without their run", &|request| recorded(
            &request.join(BUILD),
            b"desktop:lock/idle\tok\n"
        )),
        Refused::Unreleased(Unreleased::Claims(Malformed::Run))
    ));
    let refused = malformed("another-commit", &|request| {
        restated(&request.join(BUILD), |said| {
            OTHER.clone_into(&mut said.predicate.build_definition.external_parameters.commit);
        });
    });
    assert!(
        matches!(&refused, Refused::Unreleased(Unreleased::Unattested(_))),
        "{refused:?}"
    );
}

/// Verifies: REQ-SIGN-231. Technique: partition -- the claims a build
/// records: none answered, every claim of the lock held but one, one of
/// them red, all held by another run, every one held. Oracle:
/// D-20261229-1348-3 (the screen lock is built before a release), the
/// refusal naming each claim by its id.
#[test]
fn a_version_whose_run_did_not_hold_the_lock_s_claims_is_refused_naming_each() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (key_file, _, _) = key(directory.path(), "release", 7);
    let listed = entries(&[(PACKAGE, A)]);
    let sign = |name: &str, claims: &Claims| {
        let place = directory.path().join(name);
        let build = handed(&place, NAMED, &listed);
        recorded(&build, &claims.written().expect("written"));
        let (status, errors) = signed_by(&place.join(REQUEST), &key_file);
        (status, errors, names_in(&place))
    };
    // A breaker: the run answered none of them -- every claim of the lock
    // named.
    let (status, errors, written) = sign("none", &Claims::of(RUN));
    assert_eq!(status, Some(1), "{errors}");
    for id in LOCKED {
        assert!(
            errors.contains(&format!("{id} (not answered)")),
            "{id}: {errors}"
        );
    }
    assert_eq!(written, [REQUEST]);
    // A breaker: the lid's claim not answered.
    let without_lid = LOCKED
        .iter()
        .filter(|id| **id != "desktop:lock/lid")
        .fold(Claims::of(RUN), |claims, id| claims.with(id, HELD));
    let (status, errors, written) = sign("absent", &without_lid);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains(
            "refused, nothing signed: the run that tested it held no passing claim desktop:lock/lid (not answered): no version is signed whose desktop does not lock"
        ),
        "{errors}"
    );
    assert_eq!(written, [REQUEST]);
    // A breaker: Super+L's claim red.
    let (status, errors, written) = sign("red", &locked().with("desktop:lock/super-l", "failed"));
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains("held no passing claim desktop:lock/super-l (answered failed):"),
        "{errors}"
    );
    assert_eq!(written, [REQUEST]);
    // A breaker: every claim of the lock held, by another run than the one
    // that tested the build.
    let other_run = LOCKED
        .iter()
        .fold(Claims::of("stage3-run-2"), |claims, id| {
            claims.with(id, HELD)
        });
    let (status, errors, written) = sign("another-run", &other_run);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains(&format!(
            "refused, nothing signed: the release build's claims are the run stage3-run-2's, where its statement names the run {RUN}"
        )),
        "{errors}"
    );
    assert_eq!(written, [REQUEST]);
    // The passer: every claim of the lock held, others beside them.
    let (status, errors, written) = sign("passer", &locked().with("system:hostname/live", HELD));
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(written, [ANSWER, REQUEST]);
}

/// Verifies: REQ-SIGN-229. Technique: partition -- what the command comes
/// to: a signing, a refusal. Oracle: CONTRIBUTING §6b, as atomos-output
/// lays it out where nothing is drawn: the route's title first, each step
/// by its name in the order taken, and the last word -- a note where it
/// signed, an error where it refused -- last.
#[test]
fn the_command_shows_its_route_and_says_its_last_word_last() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (key_file, _, _) = key(directory.path(), "release", 7);
    let place = directory.path().join("signed");
    handed(&place, NAMED, &entries(&[(PACKAGE, A)]));
    let request = place.join(REQUEST);
    let (status, errors) = signed_by(&request, &key_file);
    assert_eq!(status, Some(0), "{errors}");
    let lines: Vec<&str> = errors.lines().collect();
    assert!(
        lines[0].starts_with(&format!("Sign the release asked in {}", request.display())),
        "{errors}"
    );
    let mut from = 0;
    for step in [
        "Check the request: your own, its build against its commit, its run's claims as its statement records them",
        "Open the release key",
        "Sign the list and CHECKS.txt, and write the answer whole",
        "Move the answer into place beside the request",
    ] {
        let at = errors[from..]
            .find(step)
            .unwrap_or_else(|| panic!("{step:?} not after the step before: {errors}"));
        from += at + step.len();
    }
    // What it signs, shown before the key is opened: the commit and its
    // version, the run, every artefact by its SHA-256.
    assert!(
        errors.contains(&format!(
            "note: signs: the release of {NAMED}, version {VERSION}"
        )),
        "{errors}"
    );
    assert!(
        errors.contains(&format!(
            "note: signs: built by {RELEASE_VM} as stage-3 run {RUN} tested it, which held every claim of the screen lock"
        )),
        "{errors}"
    );
    assert!(
        errors.contains(&format!("note: signs: {A}  {PACKAGE}")),
        "{errors}"
    );
    assert_eq!(
        lines.last().copied(),
        Some(
            format!(
                "note: signed the release of {NAMED}: its answer is {}",
                place.join(ANSWER).display()
            )
            .as_str()
        ),
        "{errors}"
    );
    // Asked again beside its answer: refused at its first step, the answer
    // as it was -- and the key never asked for: named where none is, it is
    // the request's refusal that is said.
    let before = fs::read(place.join(ANSWER).join("SHA256SUMS.sig")).expect("read");
    let (status, errors) = signed_by(&request, &directory.path().join("no-key-is-here"));
    assert_eq!(status, Some(1), "{errors}");
    let last = errors.lines().last().unwrap_or_default();
    assert!(
        last.starts_with("error: refused, nothing signed: ")
            && last.contains("is there already: an answer is never written over"),
        "{errors}"
    );
    assert_eq!(
        fs::read(place.join(ANSWER).join("SHA256SUMS.sig")).expect("read"),
        before
    );
}

/// Verifies: REQ-SIGN-160. Technique: fault injection -- no program on
/// the command's path. Oracle: the owner's ruling of 2026-12-27
/// (D-20261227-1526-10): the statement's SHA-256 and every signature are
/// made in the command's own process, no `openssl` and no `sha256sum`
/// started.
#[test]
fn a_signer_that_can_start_no_program_signs_in_its_own_process() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (key_file, _, _) = key(directory.path(), "release", 7);
    let place = directory.path().join("owner");
    let build = handed(&place, NAMED, &entries(&[(PACKAGE, A)]));
    let statement_sum = sha256(&build.join(STATEMENT_FILE));
    let nothing = directory.path().join("no-programs");
    fs::create_dir_all(&nothing).expect("made");
    let (status, _, errors) = said(
        Run::new(PROGRAM)
            .args([
                OsStr::new("sign"),
                place.join(REQUEST).as_os_str(),
                key_file.as_os_str(),
            ])
            .env("PATH", &nothing),
    );
    assert_eq!(status, Some(0), "{errors}");
    let checks = fs::read_to_string(place.join(ANSWER).join(CHECKS)).expect("CHECKS.txt");
    assert!(
        checks.contains(&format!(", SHA-256 {statement_sum}\n")),
        "{checks}"
    );
}

/// Verifies: REQ-SIGN-230. Technique: state transition -- a run stopped
/// after its answer was made whole as its part and before it was moved,
/// then run again. Oracle: the answer made whole and moved: no answer after
/// the stop, one after the next run, no part left.
#[test]
fn a_run_stopped_before_its_answer_is_moved_leaves_none_and_the_next_answers_once() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (_, _, signing) = key(directory.path(), "release", 7);
    let place = directory.path().join("owner");
    handed(&place, NAMED, &entries(&[(PACKAGE, A)]));
    let request = place.join(REQUEST);
    // The first step taken and the run stopped there, as a power loss or a
    // signal stops it: its part whole, no answer.
    let _stopped = seam::checked(&request, me())
        .expect("may be signed")
        .drafted(&signing)
        .expect("drafted");
    assert_eq!(names_in(&place), [part(ANSWER), REQUEST.to_owned()]);
    assert!(!place.join(ANSWER).exists());
    // A part of a run stopped half way through writing it, besides.
    fs::remove_file(place.join(part(ANSWER)).join(CHECKS)).expect("removed");
    // Run again: one answer, no part.
    let answer = seam::sign(&request, &signing, me()).expect("answered");
    assert!(
        matches!(&answer, Answer::Signed(signed) if signed.commit == NAMED && signed.answer == place.join(ANSWER)),
        "{answer:?}"
    );
    assert_eq!(names_in(&place), [ANSWER, REQUEST]);
    assert!(place.join(ANSWER).join(CHECKS).is_file());
    // And a draft whose answer came to its name meanwhile is not moved over
    // it.
    let other = directory.path().join("raced");
    handed(&other, NAMED, &entries(&[(PACKAGE, A)]));
    let drafted = seam::checked(&other.join(REQUEST), me())
        .expect("may be signed")
        .drafted(&signing)
        .expect("drafted");
    fs::create_dir(other.join(ANSWER)).expect("made");
    let unwritten = drafted.handed().expect_err("not moved over an answer");
    assert_eq!(unwritten.path, other.join(ANSWER));
    assert_eq!(names_in(&other.join(ANSWER)), Vec::<String>::new());
}

/// Verifies: REQ-SIGN-161, REQ-SIGN-160. Technique: invariant, metamorphic.
/// Oracle: the same inputs, the same bytes.
#[test]
fn checks_txt_is_the_same_bytes_for_the_same_request_and_nothing_where_one_thing_differs() {
    // Invariant (the coordinator's ruling (c)): the same inputs give the
    // same CHECKS.txt; metamorphic: one changed digest, commit,
    // surroundings or run writes nothing and signs nothing.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (_, _, signing) = key(directory.path(), "release", 7);
    let listed = entries(&[(PACKAGE, A)]);
    let checks = |name: &str| {
        let place = directory.path().join(name);
        handed(&place, NAMED, &listed);
        let answer = seam::sign(&place.join(REQUEST), &signing, me()).expect("answered");
        assert!(
            matches!(&answer, Answer::Signed(signed) if signed.commit == NAMED),
            "{answer:?}"
        );
        fs::read(place.join(ANSWER).join(CHECKS)).expect("CHECKS.txt")
    };
    assert_eq!(checks("first"), checks("second"));

    for case in ["digest", "commit", "surroundings", "run"] {
        let place = directory.path().join(case);
        let build = handed(&place, NAMED, &listed);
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
        let refused = refused_in(&place, &signing);
        assert!(
            matches!(refused, Refused::Unreleased(_)),
            "{case}: {refused:?}"
        );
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

/// Every path under `directory`, a directory's with `/` after it, and the
/// bytes of each file: what is there, to compare before and after.
fn tree(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pending = vec![directory.to_owned()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(&next).expect("read") {
            let entry = entry.expect("an entry");
            let path = entry.path();
            let name = path
                .strip_prefix(directory)
                .expect("beneath")
                .to_string_lossy()
                .into_owned();
            if entry.file_type().expect("its type").is_dir() {
                found.push((format!("{name}/"), Vec::new()));
                pending.push(path);
            } else {
                found.push((name, fs::read(&path).expect("read")));
            }
        }
    }
    found.sort();
    found
}

proptest! {
    // Each case makes two composite signatures: sixteen cases keep the
    // property within seconds.
    #![proptest_config(atomos_testkit::properties::with_cases(16))]

    /// Verifies: REQ-SIGN-160, REQ-SIGN-206, REQ-SIGN-229. Technique:
    /// property over lists. Oracle: the composite's verification of the
    /// list's bytes, and the tree beside the request before and after.
    #[test]
    fn what_the_command_signs_is_exactly_the_list_its_build_attests_and_it_writes_only_its_answer(
        attested in lists(),
        other in lists(),
        same in proptest::bool::ANY,
    ) {
        // Invariant: a request's statement attests `attested`, its list is
        // `listed`; signed exactly where the list is the one attested, and
        // then the signed bytes are the list's, verified under the list's
        // namespace by the public half; and whatever the request, nothing
        // is written but the answer, beside it, and nothing changed.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (_, _, signing) = key(directory.path(), "release", 7);
        let listed = if same { attested.clone() } else { other };
        let place = directory.path().join("owner");
        let build = handed(&place, NAMED, &attested);
        fs::write(build.join(SUMS), listing(&listed)).expect("written");
        let before = tree(directory.path());
        let answer = seam::sign(&place.join(REQUEST), &signing, me()).expect("answered");
        let after: Vec<(String, Vec<u8>)> = tree(directory.path())
            .into_iter()
            .filter(|(name, _)| !name.starts_with("owner/answer/"))
            .collect();
        prop_assert_eq!(&after, &before);
        let (attested, listed) = (listing(&attested), listing(&listed));
        let signed = place.join(ANSWER).join(SUMS);
        if attested == listed {
            prop_assert!(matches!(answer, Answer::Signed(_)), "{:?}", answer);
            prop_assert_eq!(fs::read(&signed).expect("read"), listed.clone());
            let signature = fs::read(place.join(ANSWER).join("SHA256SUMS.sig")).expect("read");
            prop_assert!(signing.public().verify(Namespace::ReleaseSums, &listed, &signature));
        } else {
            prop_assert!(
                matches!(
                    answer,
                    Answer::Refused(Refused::Unreleased(Unreleased::Unattested(Unattested::Subjects { side: Side::Release })))
                ),
                "{:?}",
                answer
            );
            prop_assert!(!place.join(ANSWER).exists());
        }
    }
}

/// Verifies: REQ-SIGN-205, REQ-SIGN-206. Technique: partition of forgeries.
/// Oracle: the verify module's checks.
#[test]
fn a_forged_answer_is_rejected_by_the_verifier_naming_what_is_wrong() {
    // Partition of forgeries of a signed answer (the verify module's
    // checks, in order): another list, another CHECKS.txt, a signature
    // under the other namespace, an answer of another commit, an oversized
    // signature, an empty answer; and the true answer verified.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (_, _, signing) = key(directory.path(), "release", 7);
    let listed = entries(&[(PACKAGE, A)]);
    let place = directory.path().join("owner");
    let build = release_build(&directory.path().join("build"), NAMED, &listed);
    handed(&place, NAMED, &listed);
    assert!(matches!(
        seam::sign(&place.join(REQUEST), &signing, me()),
        Ok(Answer::Signed(_))
    ));
    let answer = place.join(ANSWER);
    let public = signing.public();
    assert!(verify::checked(&answer, &build, NAMED, &public).is_ok());
    let forged = |name: &str, change: &dyn Fn(&Path)| {
        let copy = directory.path().join(name);
        fs::create_dir_all(&copy).expect("made");
        for entry in fs::read_dir(&answer).expect("read") {
            let entry = entry.expect("an entry");
            fs::copy(entry.path(), copy.join(entry.file_name())).expect("copied");
        }
        change(&copy);
        verify::checked(&copy, &build, NAMED, &public).expect_err("forged")
    };
    let rejected = forged("another-list", &|copy| {
        fs::write(copy.join(SUMS), listing(&entries(&[(PACKAGE, B)]))).expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Another(name) if name == SUMS),
        "{rejected:?}"
    );
    let rejected = forged("another-checks", &|copy| {
        fs::write(copy.join(CHECKS), "forged\n").expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Another(name) if name == CHECKS),
        "{rejected:?}"
    );
    let rejected = forged("swapped", &|copy| {
        let sums = fs::read(copy.join("SHA256SUMS.sig")).expect("read");
        let checks = fs::read(copy.join("CHECKS.txt.sig")).expect("read");
        fs::write(copy.join("SHA256SUMS.sig"), checks).expect("written");
        fs::write(copy.join("CHECKS.txt.sig"), sums).expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Unverified(name) if name == SUMS),
        "{rejected:?}"
    );
    let rejected = forged("another-commit", &|copy| {
        fs::write(copy.join(COMMIT), format!("{OTHER}\n")).expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Commit { answered, asked } if answered == OTHER && asked == NAMED),
        "{rejected:?}"
    );
    let longest = usize::try_from(LONGEST_FILE).expect("a length");
    let rejected = forged("oversized-signature", &|copy| {
        fs::write(copy.join("CHECKS.txt.sig"), vec![b'x'; longest + 1]).expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Unreleased(Unreleased::Oversized { path }) if path.ends_with("CHECKS.txt.sig")),
        "{rejected:?}"
    );
    let empty = directory.path().join("empty");
    fs::create_dir_all(&empty).expect("made");
    assert!(matches!(
        verify::checked(&empty, &build, NAMED, &public),
        Err(Rejected::Unreleased(Unreleased::Unread { .. }))
    ));
}

/// Verifies: REQ-SIGN-228, REQ-SIGN-229. Technique: partition, boundary.
/// Oracle: the program's documented exit statuses.
#[test]
fn the_program_answers_each_command_and_refuses_what_it_is_not_given() {
    // Partition of the command line (main.rs's exit statuses: 0 done, 1
    // refused, 2 not written, 3 usage): a usage error, `sign` without its
    // key file; `public` giving the seed's public half, and refusing a key
    // the rule refuses with nothing on its standard output.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (key_file, keys, signing) = key(directory.path(), "release", 7);
    let (status, _, errors) = signer(&[OsStr::new("publish")]);
    assert_eq!(status, Some(3));
    assert!(
        errors.contains(
            "usage: atomos-release-signer sign <request> <key-file> | public <key-file> | verify"
        ),
        "{errors}"
    );
    let (status, _, errors) = signer(&[OsStr::new("sign"), directory.path().as_os_str()]);
    assert_eq!(status, Some(3), "the key file not named: {errors}");

    let (status, output, errors) = signer(&[OsStr::new("public"), key_file.as_os_str()]);
    assert_eq!(status, Some(0), "{errors}");
    let public = PublicKey::read_pem(&output).expect("a public half");
    assert_eq!(public.fingerprint(), signing.public().fingerprint());
    assert_eq!(output, fs::read(keys.join(PUBLIC_KEY)).expect("read"));
    // The key named by its name alone: read in the working directory and
    // nowhere else -- two directories each holding a key of that name, each
    // answered with its own key's public half.
    let elsewhere = directory.path().join("elsewhere");
    fs::create_dir(&elsewhere).expect("made");
    let (_, _, other) = key(&elsewhere, "release", 9);
    for (place, expected) in [(directory.path(), &signing), (elsewhere.as_path(), &other)] {
        let (status, bare, errors) = said(
            Run::new(PROGRAM)
                .current_dir(place)
                .args(["public", "release.key"]),
        );
        assert_eq!(status, Some(0), "{errors}");
        assert_eq!(
            PublicKey::read_pem(&bare)
                .expect("a public half")
                .fingerprint(),
            expected.public().fingerprint(),
            "{}",
            place.display()
        );
    }
    assert_ne!(signing.public().fingerprint(), other.public().fingerprint());
    // And signed with: a request signed by the key named bare in the
    // directory the command runs in.
    let owner = directory.path().join("bare");
    handed(&owner, NAMED, &entries(&[(PACKAGE, A)]));
    let (status, _, errors) = said(Run::new(PROGRAM).current_dir(&elsewhere).args([
        OsStr::new("sign"),
        owner.join(REQUEST).as_os_str(),
        OsStr::new("release.key"),
    ]));
    assert_eq!(status, Some(0), "{errors}");
    let list = fs::read(owner.join(ANSWER).join(SUMS)).expect("signed");
    let signature = fs::read(owner.join(ANSWER).join("SHA256SUMS.sig")).expect("signed");
    assert!(
        other
            .public()
            .verify(Namespace::ReleaseSums, &list, &signature)
    );
    assert!(
        !signing
            .public()
            .verify(Namespace::ReleaseSums, &list, &signature)
    );
    let open = directory.path().join("open.key");
    fs::copy(&key_file, &open).expect("copied");
    fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).expect("mode");
    let (status, output, errors) = signer(&[OsStr::new("public"), open.as_os_str()]);
    assert_eq!(status, Some(1));
    assert!(output.is_empty(), "nothing said on standard output");
    assert!(
        errors.contains("open.key is refused") && errors.contains("(mode 0644)"),
        "{errors}"
    );
}

/// Verifies: REQ-SIGN-228. Technique: partition -- the key's file: a link,
/// a named pipe, a file with a bit of its group's, one with a bit of
/// others', a byte short, a byte long, another account's; and the command
/// run as root. Oracle: open(2), `O_NOFOLLOW`; the owner's rule
/// (D-20261223-0652-2: refused when others can read it); the key's
/// account, the one that runs the command and never root. Each refused by
/// its own cause, nothing written.
#[test]
fn the_program_signs_nothing_with_a_key_that_is_not_the_owner_s_alone() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (key_file, _, _) = key(directory.path(), "release", 7);
    let made = |name: &str, bytes: &[u8], mode: u32| {
        let path = directory.path().join(name);
        fs::write(&path, bytes).expect("written");
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("mode");
        path
    };
    let link = directory.path().join("link.key");
    std::os::unix::fs::symlink(&key_file, &link).expect("linked");
    let pipe = directory.path().join("pipe.key");
    atomos_testkit::told::pipe(&pipe);
    // A file of another account's: the host's /etc/passwd, root's -- or,
    // where the tests run in a user namespace that does not map root, the
    // overflow account's, as the kernel shows it there.
    let passwd = Path::new("/etc/passwd");
    let another = format!(
        "is the account {}'s, where it is to be",
        fs::metadata(passwd).expect("there").uid()
    );
    let cases: [(PathBuf, &str); 7] = [
        (link, "is a symbolic link, which is never followed"),
        (pipe, "is no regular file"),
        (
            made("group.key", &[7; 32], 0o640),
            "is open to its group (mode 0640)",
        ),
        (
            made("others.key", &[7; 32], 0o604),
            "is open to others than its owner and its group (mode 0604)",
        ),
        (
            made("short.key", &[7; 31], 0o600),
            "holds 31 bytes, where it is to hold 32",
        ),
        (
            made("long.key", &[7; 33], 0o600),
            "holds 33 bytes, where it is to hold 32",
        ),
        (passwd.to_path_buf(), &another),
    ];
    for (path, cause) in &cases {
        let place = directory.path().join(format!(
            "with-{}",
            path.file_name().expect("a name").to_string_lossy()
        ));
        handed(&place, NAMED, &entries(&[(PACKAGE, A)]));
        let (status, errors) = signed_by(&place.join(REQUEST), path);
        assert_eq!(status, Some(1), "{}: {errors}", path.display());
        assert!(
            errors.contains("error: nothing signed: the release key") && errors.contains(cause),
            "{}: {errors}",
            path.display()
        );
        assert_eq!(names_in(&place), [REQUEST], "{}", path.display());
    }
    // The owner's own key, run as root: refused before it is opened.
    let place = directory.path().join("as-root");
    handed(&place, NAMED, &entries(&[(PACKAGE, A)]));
    let request = place.join(REQUEST);
    let (status, _, errors) = as_root(&[
        OsStr::new("sign"),
        request.as_os_str(),
        key_file.as_os_str(),
    ]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("never by root"), "{errors}");
    assert_eq!(names_in(&place), [REQUEST]);
    // And the same key as the test's own account: signed.
    let (status, errors) = signed_by(&request, &key_file);
    assert_eq!(status, Some(0), "{errors}");
}

/// Verifies: REQ-SIGN-229, REQ-SIGN-230. Technique: fault injection.
/// Oracle: the program's documented exit statuses.
#[test]
fn the_program_says_what_it_could_not_write_and_which_atomos_made_it() {
    // Fault injection: a request in a directory the owner may read and not
    // write -> nothing answered, what could not be written said, status 2;
    // and `--version`, which every program of atomos's answers (decision
    // 0068).
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (key_file, _, _) = key(directory.path(), "release", 7);
    let (status, version, _) = signer(&[OsStr::new("--version")]);
    assert_eq!(status, Some(0));
    assert!(
        String::from_utf8_lossy(&version).starts_with("atomos-release-signer "),
        "{}",
        String::from_utf8_lossy(&version)
    );
    let place = directory.path().join("owner");
    handed(&place, NAMED, &entries(&[(PACKAGE, A)]));
    fs::set_permissions(&place, fs::Permissions::from_mode(0o500)).expect("its mode");
    let (status, errors) = signed_by(&place.join(REQUEST), &key_file);
    fs::set_permissions(&place, fs::Permissions::from_mode(0o700)).expect("its mode");
    assert_eq!(status, Some(2), "{errors}");
    assert!(
        errors.contains("error: no answer handed over: ")
            && errors.contains("answer.part could not be written"),
        "{errors}"
    );
    assert_eq!(names_in(&place), [REQUEST]);
}

/// Verifies: REQ-SIGN-205. Technique: partition. Oracle: the program's
/// documented exit statuses: 4, no verdict, where the public half is not
/// read -- never 1, which tells the lane the answer is no signature.
#[test]
fn the_verifier_gives_no_verdict_on_a_public_half_that_is_not_there_or_no_pem() {
    // Partition of the public half `verify` is given: not there, no PEM.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let words = |key: &Path| {
        vec![
            OsStr::new("verify").to_owned(),
            exchange.as_os_str().to_owned(),
            exchange.as_os_str().to_owned(),
            OsStr::new(NAMED).to_owned(),
            key.as_os_str().to_owned(),
        ]
    };
    let missing = directory.path().join("no-key.pem");
    let arguments = words(&missing);
    let arguments: Vec<&OsStr> = arguments
        .iter()
        .map(std::ffi::OsString::as_os_str)
        .collect();
    let (status, _, errors) = signer(&arguments);
    assert_eq!(status, Some(4));
    assert!(errors.contains("no-key.pem could not be read"), "{errors}");
    let garbled = directory.path().join("garbled.pem");
    fs::write(&garbled, "no PEM\n").expect("written");
    let arguments = words(&garbled);
    let arguments: Vec<&OsStr> = arguments
        .iter()
        .map(std::ffi::OsString::as_os_str)
        .collect();
    let (status, _, errors) = signer(&arguments);
    assert_eq!(status, Some(4));
    assert!(
        errors.contains("is no public half of a composite key"),
        "{errors}"
    );
}

/// Verifies: REQ-SIGN-207. Technique: partition. Oracle: observation of the
/// dynamic section.
#[test]
fn the_signer_links_debian_s_libraries_and_no_others() {
    // What the one process that holds the release key is linked against
    // (decision 0039): the C library and OpenSSL, through the composite,
    // and nothing else. Oracle: the program's dynamic section.
    let linked = atomos_testkit::linked::read(PROGRAM).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "libssl.so.3"
        ]
    );
}

/// Verifies: REQ-SIGN-207. Technique: exhaustive. Oracle: cargo tree's
/// resolve of the signer alone.
#[test]
fn the_signer_s_dependency_closure_is_the_golden_list() {
    // Specification (archreview-r16 R16-2 (e), r23 R23-3 (1)): the process
    // that opens the release key builds on a small, named closure; any
    // crate it comes to link is a reviewed change of this list. Oracle:
    // `cargo tree`'s resolve of the signer alone, its features as a build
    // of it unifies them, the normal dependencies alone, for the target
    // the owner's computer runs. Blessed by ATOMOS_BLESS=1.
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let said = Run::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--offline",
            "--package",
            "atomos-release-signer",
            "--edges",
            "normal",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--manifest-path",
        ])
        .args([manifest.join("../../Cargo.toml")])
        .timeout(Timeout::Build)
        .output()
        .expect("cargo ran");
    assert!(
        said.status.success(),
        "{}",
        String::from_utf8_lossy(&said.stderr)
    );
    // Each line a package as `name vX.Y.Z`, a path's after it, and `(*)`
    // where it was listed before; the signer itself first.
    let closure: std::collections::BTreeSet<String> = String::from_utf8_lossy(&said.stdout)
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            Some(format!(
                "{} {}",
                words.next()?,
                words.next()?.strip_prefix('v')?
            ))
        })
        .collect();
    let listed: String = closure.iter().fold(String::new(), |mut listed, name| {
        listed.push_str(name);
        listed.push('\n');
        listed
    });
    atomos_testkit::golden::held(manifest.join("tests/golden/closure/closure.txt"), listed);
}
