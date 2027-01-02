// SPDX-License-Identifier: Apache-2.0

//! A project's dependencies supplied to its command (decision 0326 point 21,
//! roadmap M15.92): an npm project's packages, a Rust project's crates and
//! a Go project's modules read from their locks, fetched once through the
//! one cache and held to their hashes, laid where npm, Cargo and `go` read
//! them offline -- and each of those tools itself, the oracle, building a
//! real project from what atomos laid, in a namespace with no network.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_catalogue::Kind;
use atomos_ecosystem::Admitted;
use atomos_engine::ecosystem::{self, Error};
use atomos_engine::store::Cache;
use atomos_engine::upstream::Unfetched;
use atomos_journal::Priority;
use atomos_journal::message::build::{FETCHED_NOT_KEPT, SUPPLY_LEFT_UNFINISHED};
use tempfile::TempDir;

/// The fixtures: a project built with npm, and the registry's files its
/// lock pins, as the registry serves them.
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/npm")
}

/// The registry's files, by the address the parity project's lock names.
fn registry() -> BTreeMap<String, Vec<u8>> {
    ["is-number-6.0.0", "is-number-7.0.0", "is-odd-3.0.1"]
        .iter()
        .map(|file| {
            let name = file.rsplit_once('-').map_or(*file, |(name, _)| name);
            (
                format!("https://registry.npmjs.org/{name}/-/{file}.tgz"),
                std::fs::read(fixtures().join(format!("registry/{file}.tgz")))
                    .expect("a fixture of the registry"),
            )
        })
        .collect()
}

/// The parity project's lock.
fn parity_lock() -> Vec<u8> {
    std::fs::read(fixtures().join("parity/package-lock.json")).expect("the fixture's lock")
}

/// A registry that serves `files` and counts what it is asked.
struct Registry {
    files: BTreeMap<String, Vec<u8>>,
    asked: AtomicUsize,
}

impl Registry {
    fn of(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            files,
            asked: AtomicUsize::new(0),
        }
    }

    /// What it serves of `url`, or an answer that it has not got it.
    fn fetch(&self, url: &str, largest: u64) -> Result<Vec<u8>, Unfetched> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            largest,
            ecosystem::LARGEST,
            "a package is read up to the bound"
        );
        self.files
            .get(url)
            .cloned()
            .ok_or_else(|| Unfetched::Unkept {
                url: url.to_owned(),
                why: std::io::Error::from(std::io::ErrorKind::NotFound),
            })
    }
}

/// The file npm's cache holds the package at `url` under: its content
/// store, by the SHA-512 the parity project's lock pins it by, its
/// `integrity` -- the hash cacache looks it up by.
fn content_path(into: &Path, url: &str) -> PathBuf {
    let lock: atomos_json::Value =
        atomos_json::from_slice(&parity_lock()).expect("the fixture's lock is JSON");
    let integrity = lock["packages"]
        .as_object()
        .expect("the lock's packages")
        .values()
        .find(|package| package["resolved"] == url)
        .and_then(|package| package["integrity"].as_str())
        .expect("the lock pins the package");
    let pin = atomos_cryptography::base64::decode(
        integrity
            .strip_prefix("sha512-")
            .expect("pinned by SHA-512"),
    )
    .expect("base64")
    .try_into()
    .expect("a SHA-512");
    let encoded =
        atomos_hexadecimal::encode(atomos_cryptography::digest::Pinned::read(pin).bytes());
    into.join("_cacache/content-v2/sha512")
        .join(&encoded[..2])
        .join(&encoded[2..4])
        .join(&encoded[4..])
}

/// Where a supply to `into` is laid until it is whole.
fn laying(into: &Path) -> PathBuf {
    let mut laying = into.as_os_str().to_owned();
    laying.push(".laying");
    PathBuf::from(laying)
}

/// The parity project's lock, its package `place` pinned by `integrity`.
fn pinned_by(place: &str, integrity: &str) -> Vec<u8> {
    let mut lock: atomos_json::Value =
        atomos_json::from_slice(&parity_lock()).expect("the fixture's lock is JSON");
    lock["packages"][place]["integrity"] = atomos_json::Value::from(integrity);
    atomos_json::to_vec(&lock).expect("JSON")
}

/// Verifies: REQ-ECOSYSTEM-6. Technique: state-transition -- an empty
/// cache, then the same project again with the registry gone. Oracle:
/// decision 0326 point 21 and Q-307 -- each package fetched once, held to
/// the SHA-512 its lock names, and laid where cacache's
/// `lib/content/path.js` finds it by that hash; the second supply fetches
/// nothing and lays the same bytes.
#[test]
fn a_project_s_packages_are_fetched_once_kept_and_laid_where_npm_reads_them_by_their_hash() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let cache = Cache::at(workspace.path().join("cache")).expect("a usable cache");
    let files = registry();
    let served = Registry::of(files.clone());
    let first = workspace.path().join("first");
    let supplied = ecosystem::npm(
        &cache,
        &|url, largest| served.fetch(url, largest),
        &parity_lock(),
        &Admitted::registry_alone(),
        &first,
    )
    .expect("supplied");
    assert_eq!(served.asked.load(Ordering::SeqCst), 3);
    assert_eq!(
        supplied
            .downloads
            .iter()
            .map(|pinned| (pinned.entry.as_str(), pinned.version.as_str()))
            .collect::<Vec<_>>(),
        [
            ("node_modules/is-number", "7.0.0"),
            ("node_modules/is-odd", "3.0.1"),
            ("node_modules/is-odd/node_modules/is-number", "6.0.0"),
        ]
    );
    assert_eq!(supplied.findings, [], "no package runs a script");
    for (url, bytes) in &files {
        assert_eq!(
            &std::fs::read(content_path(&first, url)).expect("laid"),
            bytes
        );
    }

    let gone = Registry::of(BTreeMap::new());
    let second = workspace.path().join("second");
    ecosystem::npm(
        &cache,
        &|url, largest| gone.fetch(url, largest),
        &parity_lock(),
        &Admitted::registry_alone(),
        &second,
    )
    .expect("supplied from the cache");
    assert_eq!(
        gone.asked.load(Ordering::SeqCst),
        0,
        "nothing fetched again"
    );
    for (url, bytes) in &files {
        assert_eq!(
            &std::fs::read(content_path(&second, url)).expect("laid"),
            bytes
        );
    }
}

/// Verifies: REQ-ECOSYSTEM-6. Technique: fault injection -- the registry
/// serves another file for one package, and serves none for another.
/// Oracle: decision 0326 ("checked on every read, fail-closed") -- the
/// supply is refused naming the entry, and nothing is laid.
#[test]
fn a_package_that_is_not_the_file_pinned_or_not_had_is_refused_and_nothing_laid() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let mut files = registry();
    let swapped = "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz";
    files.insert(swapped.to_owned(), b"another file".to_vec());
    let served = Registry::of(files);
    let into = workspace.path().join("laid");
    let error = ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        &parity_lock(),
        &Admitted::registry_alone(),
        &into,
    )
    .expect_err("refused");
    let Error::Mismatched {
        entry,
        url,
        length,
        digest,
    } = &error
    else {
        panic!("a mismatch: {}", atomos_error::said(&error));
    };
    assert_eq!(
        (entry.as_str(), url.as_str(), *length),
        ("node_modules/is-odd", swapped, 12)
    );
    assert!(digest.starts_with("sha512:090a6758"), "{digest}");
    assert!(!into.exists(), "nothing laid");
    assert!(!laying(&into).exists(), "nothing left half laid");

    let mut files = registry();
    files.remove("https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz");
    let served = Registry::of(files);
    let error = ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        &parity_lock(),
        &Admitted::registry_alone(),
        &into,
    )
    .expect_err("refused");
    assert!(
        matches!(&error, Error::Unfetched { entry, .. } if entry == "node_modules/is-odd/node_modules/is-number"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!into.exists(), "nothing laid");
    assert!(!laying(&into).exists(), "nothing left half laid");
}

/// Verifies: REQ-ECOSYSTEM-3, REQ-ECOSYSTEM-5. Technique: fault-injection
/// -- a lock with an entry from version control, and one that is no lock.
/// Oracle: specification -- decision 0326 point 21: the lock is refused
/// before anything is fetched.
#[test]
fn a_refused_or_unread_lock_fetches_nothing() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let lock = String::from_utf8(parity_lock()).expect("UTF-8").replace(
        "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz",
        "git+https://github.com/example/is-odd.git#0123456789",
    );
    let served = Registry::of(registry());
    let error = ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        lock.as_bytes(),
        &Admitted::registry_alone(),
        &workspace.path().join("laid"),
    )
    .expect_err("refused");
    assert!(matches!(&error, Error::Refused(refusals) if refusals.refused().len() == 1));
    assert!(atomos_error::said(&error).contains("node_modules/is-odd: it names version control"));
    let error = ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        b"not json",
        &Admitted::registry_alone(),
        &workspace.path().join("laid"),
    )
    .expect_err("refused");
    assert!(
        matches!(&error, Error::Unread(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(served.asked.load(Ordering::SeqCst), 0);
    assert!(!workspace.path().join("laid").exists());
}

/// Verifies: REQ-ECOSYSTEM-6. Technique: partition -- one file at two
/// places of the lock, and a package pinned by SHA-256 rightly and wrongly.
/// Oracle: specification -- Q-307 (one fetch of a file of a known digest)
/// and cacache's `lib/content/path.js`, which keeps a file under the
/// algorithm of the hash it is looked up by.
#[test]
fn a_file_is_fetched_once_however_often_the_lock_names_it_and_held_to_the_hash_it_is_pinned_by() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let files = registry();
    let seven_at = "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz";
    let seven = &files[seven_at];

    let mut twice: atomos_json::Value =
        atomos_json::from_slice(&parity_lock()).expect("the fixture's lock is JSON");
    twice["packages"]["node_modules/is-odd/node_modules/is-number"] =
        twice["packages"]["node_modules/is-number"].clone();
    let served = Registry::of(files.clone());
    let into = workspace.path().join("twice");
    let supplied = ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        &atomos_json::to_vec(&twice).expect("JSON"),
        &Admitted::registry_alone(),
        &into,
    )
    .expect("supplied");
    assert_eq!(supplied.downloads.len(), 3);
    assert_eq!(
        served.asked.load(Ordering::SeqCst),
        2,
        "is-number 7.0.0 once"
    );
    assert_eq!(
        &std::fs::read(content_path(&into, seven_at)).expect("laid"),
        seven
    );

    let sha256 = atomos_cryptography::digest::content(seven);
    let integrity = format!("sha256-{}", atomos_cryptography::base64::encode(&sha256));
    let served = Registry::of(files.clone());
    let into = workspace.path().join("sha256");
    ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        &pinned_by("node_modules/is-number", &integrity),
        &Admitted::registry_alone(),
        &into,
    )
    .expect("supplied");
    let encoded = atomos_hexadecimal::encode(sha256);
    let laid = into
        .join("_cacache/content-v2/sha256")
        .join(&encoded[..2])
        .join(&encoded[2..4])
        .join(&encoded[4..]);
    assert_eq!(&std::fs::read(laid).expect("laid by its SHA-256"), seven);

    let other = format!(
        "sha256-{}",
        atomos_cryptography::base64::encode(&atomos_cryptography::digest::content(b"another"))
    );
    let error = ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        &pinned_by("node_modules/is-number", &other),
        &Admitted::registry_alone(),
        &workspace.path().join("other"),
    )
    .expect_err("refused");
    assert!(
        matches!(&error, Error::Mismatched { digest, .. } if digest.starts_with("sha256:")),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-ECOSYSTEM-6. Technique: fault-injection -- the place to
/// lay at under a file, then already taken. Oracle: specification -- the
/// supply is whole or not at all, and never laid over what is there.
#[test]
fn a_supply_that_cannot_be_laid_lays_nothing_and_never_over_what_is_there() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let served = Registry::of(registry());
    let file = workspace.path().join("a-file");
    std::fs::write(&file, b"a file").expect("a file");
    let error = ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        &parity_lock(),
        &Admitted::registry_alone(),
        &file.join("laid"),
    )
    .expect_err("refused");
    assert!(
        matches!(&error, Error::Unlaid { path, .. } if *path == laying(&file.join("laid"))),
        "{}",
        atomos_error::said(&error)
    );

    let taken = workspace.path().join("taken");
    std::fs::create_dir(&taken).expect("a directory");
    std::fs::write(taken.join("mine"), b"mine").expect("a file in it");
    let error = ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        &parity_lock(),
        &Admitted::registry_alone(),
        &taken,
    )
    .expect_err("refused");
    assert!(
        matches!(&error, Error::Unlaid { path, .. } if *path == taken),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(std::fs::read(taken.join("mine")).expect("kept"), b"mine");
    assert!(!taken.join("_cacache").exists());
    assert!(!laying(&taken).exists(), "nothing left half laid");
}

/// Verifies: REQ-ECOSYSTEM-6. Technique: fault-injection -- a blob store
/// that cannot keep, and one an interrupted supply left half laid. Oracle:
/// specification -- §5d rule 39: what is not kept is said with its cause,
/// and the supply goes on.
#[test]
fn a_package_not_kept_is_said_and_still_laid_and_what_an_interrupted_supply_left_is_replaced() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let cache = Cache::at(workspace.path().join("cache")).expect("a store");
    let blobs = workspace.path().join("cache/blobs");
    std::fs::create_dir_all(&blobs).expect("its place");
    let into = workspace.path().join("laid");
    std::fs::create_dir_all(laying(&into)).expect("a supply interrupted");
    std::fs::write(laying(&into).join("stale"), b"left").expect("what it left");
    let files = registry();
    let served = Registry::of(files.clone());
    {
        // The blob store's own folder read-only, the folder a download
        // arrives in as it was, which it must write to be fetched at all; a
        // fresh store holds no folder of a key's.
        let read_only = atomos_testkit::read_only::ReadOnly::of([blobs]).expect("read-only");
        let log = atomos_testkit::heard::listen();
        let supplied = ecosystem::npm(
            &cache,
            &|url, largest| served.fetch(url, largest),
            &parity_lock(),
            &Admitted::registry_alone(),
            &into,
        );
        // Its own again, to be removed.
        drop(read_only);
        supplied.expect("not kept is no failure");
        let heard = log.said();
        assert!(
            heard.iter().any(|line| {
                line.is(&FETCHED_NOT_KEPT)
                    && line.priority == Priority::Info
                    && line.text.starts_with(
                        "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz: not kept, so \
                         fetched again next time: ",
                    )
                    && line.text.contains("Permission denied")
            }),
            "{heard:?}"
        );
    }
    for (url, bytes) in &files {
        assert_eq!(
            &std::fs::read(content_path(&into, url)).expect("laid"),
            bytes
        );
    }
    assert!(!laying(&into).exists());
    assert!(
        !into.join("stale").exists(),
        "nothing an interrupted supply left"
    );
}

/// Verifies: REQ-ECOSYSTEM-6. Technique: fault-injection -- the place
/// being laid made read-only while the packages are fetched, and a fetch
/// that panics. Oracle: specification -- a store not laid refuses the
/// supply, naming where, and nothing is at its name; a fetch's panic is the
/// caller's, not swallowed by the threads that fetch.
#[test]
fn a_store_that_cannot_be_laid_or_a_fetch_that_panics_lays_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let into = workspace.path().join("laid");
    let files = registry();
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the place it lays into to provoke a refusal"
    )]
    let read_only = |url: &str, _largest: u64| {
        std::fs::set_permissions(laying(&into), std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        files.get(url).cloned().ok_or_else(|| Unfetched::Unkept {
            url: url.to_owned(),
            why: std::io::Error::from(std::io::ErrorKind::NotFound),
        })
    };
    let error = ecosystem::npm(
        &Cache::none(),
        &read_only,
        &parity_lock(),
        &Admitted::registry_alone(),
        &into,
    )
    .expect_err("refused");
    if laying(&into).exists() {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the place it laid into again"
        )]
        std::fs::set_permissions(laying(&into), std::fs::Permissions::from_mode(0o700))
            .expect("its own again, to be removed");
    }
    assert!(
        matches!(&error, Error::Unlaid { path, .. } if path.starts_with(laying(&into))),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!into.exists(), "nothing laid");

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ecosystem::npm(
            &Cache::none(),
            &|_url, _largest| panic!("the registry's stand-in panics"),
            &parity_lock(),
            &Admitted::registry_alone(),
            &workspace.path().join("panicked"),
        )
    }));
    let panic = panicked.expect_err("the fetch's panic reaches the caller");
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"the registry's stand-in panics")
    );
}

/// Verifies: REQ-ECOSYSTEM-6. Technique: fault-injection -- the directory
/// that holds the place made read-only while a package is fetched, which
/// fails, so that what was half laid cannot be removed; then a supply to
/// the same place. Oracle: specification -- §5d rule 39: what is left is
/// said with its cause, and the next supply that cannot clear it lays
/// nothing.
#[test]
fn what_a_failed_supply_cannot_remove_is_said_and_the_next_supply_lays_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let holder = workspace.path().join("holder");
    std::fs::create_dir(&holder).expect("a directory");
    let into = holder.join("laid");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the directory it just made to provoke a refusal"
    )]
    let unremovable = |url: &str, _largest: u64| {
        std::fs::set_permissions(&holder, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        Err(Unfetched::Unkept {
            url: url.to_owned(),
            why: std::io::Error::from(std::io::ErrorKind::NotFound),
        })
    };
    let log = atomos_testkit::heard::listen();
    let first = ecosystem::npm(
        &Cache::none(),
        &unremovable,
        &parity_lock(),
        &Admitted::registry_alone(),
        &into,
    );
    let second = ecosystem::npm(
        &Cache::none(),
        &unremovable,
        &parity_lock(),
        &Admitted::registry_alone(),
        &into,
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens the directory it made again, to be removed"
    )]
    std::fs::set_permissions(&holder, std::fs::Permissions::from_mode(0o700))
        .expect("its own again, to be removed");
    let first = first.expect_err("refused");
    assert!(
        matches!(&first, Error::Unfetched { .. }),
        "{}",
        atomos_error::said(&first)
    );
    let heard = log.said();
    assert!(
        heard.iter().any(|line| line.is(&SUPPLY_LEFT_UNFINISHED)
            && line.priority == Priority::Info
            && line.text.starts_with(&format!(
                "{}: a supply not finished is left, and the next one removes it: ",
                laying(&into).display()
            ))
            && line.text.contains("Permission denied")),
        "{heard:?}"
    );
    let second = second.expect_err("refused");
    assert!(
        matches!(&second, Error::Unlaid { path, .. } if *path == laying(&into)),
        "{}",
        atomos_error::said(&second)
    );
    assert!(!into.exists(), "nothing laid");
}

/// Verifies: REQ-ECOSYSTEM-7. Technique: partition -- two versions of one
/// package with an install script, another package with one, and a package
/// without. Oracle: specification -- decision 0326 point 21 (install
/// scripts off): one note, naming each package once by its name.
#[test]
fn packages_with_install_scripts_are_named_once_in_one_note_and_their_scripts_stay_off() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let mut lock: atomos_json::Value =
        atomos_json::from_slice(&parity_lock()).expect("the fixture's lock is JSON");
    for place in [
        "node_modules/is-odd",
        "node_modules/is-number",
        "node_modules/is-odd/node_modules/is-number",
    ] {
        lock["packages"][place]["hasInstallScript"] = atomos_json::Value::Bool(true);
    }
    let served = Registry::of(registry());
    let supplied = ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        &atomos_json::to_vec(&lock).expect("JSON"),
        &Admitted::registry_alone(),
        &workspace.path().join("laid"),
    )
    .expect("supplied");
    let found: Vec<(&str, Option<&str>, Kind)> = supplied
        .findings
        .iter()
        .map(|finding| (finding.id(), finding.subject.as_deref(), finding.entry.kind))
        .collect();
    assert_eq!(found, [("install-scripts-off", None, Kind::Information)]);
    assert!(
        supplied.findings[0]
            .text
            .starts_with("the install scripts of is-number, is-odd stay off"),
        "{}",
        supplied.findings[0].text
    );
}

/// Verifies: REQ-ECOSYSTEM-7. Technique: partition -- each switch npm's
/// `config` documentation names for the cache, the network and scripts.
/// Oracle: specification -- decision 0326 point 17 (the fixed environment
/// keeps install scripts off) and "The network".
#[test]
fn npm_runs_offline_from_its_cache_with_every_install_script_off() {
    assert_eq!(
        ecosystem::npm_environment(Path::new("/run/dependencies/npm")),
        [
            ("npm_config_cache", "/run/dependencies/npm".to_owned()),
            ("npm_config_offline", "true".to_owned()),
            ("npm_config_ignore_scripts", "true".to_owned()),
            ("npm_config_audit", "false".to_owned()),
            ("npm_config_fund", "false".to_owned()),
            ("npm_config_update_notifier", "false".to_owned()),
        ]
    );
}

/// Verifies: REQ-ECOSYSTEM-8. Technique: differential, fault-injection --
/// Debian's npm and Node.js, pinned (decision 0077), against what atomos
/// laid. Oracle: reference -- npm itself installs a small project of real
/// registry packages from the cache atomos laid and builds it, in
/// namespaces of its own whose network has no interface up, as a command
/// runs (decision 0326, "The network"): every package where the lock places
/// it, and the build's answer the one the packages give. Its breaker: with
/// one package taken out of what atomos laid, npm has it from nowhere and
/// installs nothing.
#[test]
#[ignore = "an oracle: needs the pinned npm and Node.js, and unshare, and the mechanism stage runs it"]
fn npm_builds_a_real_project_without_a_network_from_what_atomos_laid() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let cache = workspace.path().join("npm");
    let served = Registry::of(registry());
    ecosystem::npm(
        &Cache::none(),
        &|url, largest| served.fetch(url, largest),
        &parity_lock(),
        &Admitted::registry_alone(),
        &cache,
    )
    .expect("supplied");
    let project = workspace.path().join("parity");
    std::fs::create_dir(&project).expect("made");
    for file in ["package.json", "package-lock.json", "build.js"] {
        std::fs::copy(fixtures().join("parity").join(file), project.join(file)).expect("copied");
    }
    // The breaker first: with one package taken out of what atomos laid,
    // npm finds it nowhere -- not in its cache, and with no network not at
    // the registry -- and installs nothing.
    let is_odd = content_path(
        &cache,
        "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz",
    );
    let kept = std::fs::read(&is_odd).expect("laid");
    std::fs::remove_file(&is_odd).expect("taken out");
    let refused = npm(&project, &cache, &["ci"]);
    assert!(!refused.status.success(), "{}", told(&refused));
    assert!(told(&refused).contains("ENOTCACHED"), "{}", told(&refused));
    assert!(!project.join("node_modules/is-odd").exists());
    std::fs::write(&is_odd, kept).expect("laid again");

    for arguments in [&["ci"][..], &["run", "build"]] {
        let output = npm(&project, &cache, arguments);
        assert!(
            output.status.success(),
            "npm {arguments:?}: {}",
            told(&output)
        );
    }
    assert_eq!(
        std::fs::read_to_string(project.join("out/parity.txt")).expect("built"),
        "1 odd\n2 even\n3 odd\nx no number\n"
    );
    for (place, version) in [
        ("node_modules/is-number", "7.0.0"),
        ("node_modules/is-odd", "3.0.1"),
        ("node_modules/is-odd/node_modules/is-number", "6.0.0"),
    ] {
        let manifest = std::fs::read_to_string(project.join(place).join("package.json"))
            .expect("installed where the lock places it");
        assert!(
            manifest.contains(&format!("\"version\": \"{version}\"")),
            "{place}: {manifest}"
        );
    }
}

/// The programs the oracle runs, as Debian's packages install them: each
/// must be in the pinned environment, so that a missing pin fails rather
/// than being masked by the machine's own.
const NPM: &[&str] = &[
    "/usr/bin/npm",
    "/usr/bin/node",
    "/usr/share/nodejs/npm/bin/npm-cli.js",
];

/// What npm says when run with `arguments` in `project`, its cache at
/// `cache`, in namespaces of its own -- user, mount, network and process --
/// with the pinned environment laid over the machine's and the environment
/// a command's npm is given ([`ecosystem::npm_environment`]).
fn npm(project: &Path, cache: &Path, arguments: &[&str]) -> std::process::Output {
    let environment = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT)
        .map_or_else(PathBuf::new, PathBuf::from);
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; exec \"$@\"",
        atomos_testkit::oracle::laid_over()
    );
    for pinned in NPM {
        assert!(
            environment.join(pinned.trim_start_matches('/')).exists(),
            "{pinned} is not in the pinned environment {}: name its package in \
             ci/oracles/packages, and run `cargo xtask oracle update`",
            environment.display()
        );
    }
    // A program the test starts runs through within its category's bound,
    // the namespaces' first process ended with it.
    let bound = atomos_testkit::timeout::Timeout::Start
        .duration()
        .as_secs()
        .to_string();
    let home = project.join("home");
    std::fs::create_dir_all(&home).expect("a home");
    atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            &bound,
            "sh",
            "-c",
            &script,
            "oracle",
            "npm",
        ])
        .args(arguments)
        .envs(ecosystem::npm_environment(cache))
        .env("HOME", &home)
        .env("LC_ALL", "C.UTF-8")
        .current_dir(project)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "unshare runs: util-linux's, which every Debian machine has: {}",
                atomos_error::said(&error)
            )
        })
}

/// How `output` ended and what it said, for a failure's message.
fn told(output: &std::process::Output) -> String {
    format!(
        "{} (timeout's 124: past its bound): {}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Where crates.io serves every `.crate`, as the engine fetches them.
const CRATES: &str = atomos_oci::bases::CRATES;

/// Real crates as crates.io serves them, which atomos-ecosystem's own
/// tests hold to crates.io's index: the parity project's.
fn crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-ecosystem/data/crates")
}

/// crates.io, as the parity project's crates are served from it, by their
/// addresses.
fn crates_io() -> BTreeMap<String, Vec<u8>> {
    [
        ("cfg-if", "1.0.0"),
        ("is-docker", "0.2.0"),
        ("is-wsl", "0.4.0"),
        ("once_cell", "1.21.3"),
        ("path-absolutize", "4.0.1"),
        ("path-dedot", "4.0.1"),
    ]
    .iter()
    .map(|(name, version)| {
        (
            format!("{CRATES}/{name}/{name}-{version}.crate"),
            std::fs::read(crates().join(format!("{name}-{version}.crate")))
                .expect("a fixture of crates.io"),
        )
    })
    .collect()
}

/// The parity project's manifest: four crates of crates.io, two of which
/// bring three more.
const PARITY_MANIFEST: &str = "[package]\nname = \"parity\"\nversion = \"0.1.0\"\n\
    edition = \"2021\"\npublish = false\n\n[dependencies]\ncfg-if = \"1.0.0\"\n\
    is-wsl = \"0.4.0\"\nonce_cell = \"1.21.3\"\npath-absolutize = \"4.0.1\"\n\n[workspace]\n";

/// The parity project's program: each crate it links used.
const PARITY_PROGRAM: &str = "use std::path::Path;\n\n\
    use once_cell::sync::Lazy;\nuse path_absolutize::Absolutize as _;\n\n\
    cfg_if::cfg_if! {\n    if #[cfg(unix)] {\n        const SYSTEM: &str = \"unix\";\n    } \
    else {\n        const SYSTEM: &str = \"another\";\n    }\n}\n\n\
    static GREETING: Lazy<String> = Lazy::new(|| format!(\"built for {SYSTEM}\"));\n\n\
    fn main() {\n    let _linked: fn() -> bool = is_wsl::is_wsl;\n    \
    println!(\"{}\", *GREETING);\n    \
    match Path::new(\"/a/b/../c\").absolutize() {\n        \
    Ok(path) => println!(\"{}\", path.display()),\n        \
    Err(error) => println!(\"{error}\"),\n    }\n}\n";

/// The parity project's lock, as Cargo 1.101 writes it.
const PARITY_LOCK: &str = "# This file is automatically @generated by Cargo.\n\
# It is not intended for manual editing.\nversion = 4\n\n\
[[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd\"\n\n\
[[package]]\nname = \"is-docker\"\nversion = \"0.2.0\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"928bae27f42bc99b60d9ac7334e3a21d10ad8f1835a4e12ec3ec0464765ed1b3\"\n\
dependencies = [\n \"once_cell\",\n]\n\n\
[[package]]\nname = \"is-wsl\"\nversion = \"0.4.0\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"173609498df190136aa7dea1a91db051746d339e18476eed5ca40521f02d7aa5\"\n\
dependencies = [\n \"is-docker\",\n \"once_cell\",\n]\n\n\
[[package]]\nname = \"once_cell\"\nversion = \"1.21.3\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"42f5e15c9953c5e4ccceeb2e7382a716482c34515315f7b03532b8b4e8393d2d\"\n\n\
[[package]]\nname = \"parity\"\nversion = \"0.1.0\"\n\
dependencies = [\n \"cfg-if\",\n \"is-wsl\",\n \"once_cell\",\n \"path-absolutize\",\n]\n\n\
[[package]]\nname = \"path-absolutize\"\nversion = \"4.0.1\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"f808742975794703469f67a28dd14b1d1009a1743c18b0353b4b951dbb0068ad\"\n\
dependencies = [\n \"path-dedot\",\n]\n\n\
[[package]]\nname = \"path-dedot\"\nversion = \"4.0.1\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"03351d0f1c066c114015408dc6a3e101f080fc03ef9d8d799aa58ec760cac5a6\"\n";

/// A registry that serves `files` and counts what it is asked: crates.io
/// or Go's proxy.
fn registry_serving(files: BTreeMap<String, Vec<u8>>) -> Registry {
    Registry::of(files)
}

/// Verifies: REQ-ECOSYSTEM-11. Technique: state-transition -- an empty
/// cache, then the same project again with crates.io gone. Oracle:
/// specification -- the Cargo Book's "Source Replacement": each crate
/// unpacked below its `<name>-<version>` folder, every file of its archive
/// as the archive holds it, beside the checksum file that names the lock's
/// checksum, and a home whose configuration takes crates.io's crates from
/// the folder of them; the second supply fetches nothing.
#[test]
fn a_rust_project_s_crates_are_laid_as_the_directory_source_cargo_takes_crates_io_s_from() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let cache = Cache::at(workspace.path().join("cache")).expect("a usable cache");
    let files = crates_io();
    let served = registry_serving(files.clone());
    let first = workspace.path().join("first");
    let supplied = ecosystem::cargo(
        (&cache, &|url, largest| served.fetch(url, largest)),
        PARITY_LOCK.as_bytes(),
        CRATES,
        &first,
    )
    .expect("supplied");
    assert_eq!(served.asked.load(Ordering::SeqCst), 6);
    assert_eq!(
        supplied
            .downloads
            .iter()
            .map(|pinned| pinned.entry.as_str())
            .collect::<Vec<_>>(),
        [
            "cfg-if 1.0.0",
            "is-docker 0.2.0",
            "is-wsl 0.4.0",
            "once_cell 1.21.3",
            "path-absolutize 4.0.1",
            "path-dedot 4.0.1",
        ]
    );
    assert_eq!(supplied.findings, [], "a build script is no install script");
    let mut folders = std::fs::read_dir(first.join("crates"))
        .expect("laid")
        .map(|each| {
            each.expect("a folder")
                .file_name()
                .into_string()
                .expect("named")
        })
        .collect::<Vec<_>>();
    folders.sort();
    assert_eq!(
        folders,
        [
            "cfg-if-1.0.0",
            "is-docker-0.2.0",
            "is-wsl-0.4.0",
            "once_cell-1.21.3",
            "path-absolutize-4.0.1",
            "path-dedot-4.0.1",
        ]
    );
    assert_eq!(
        std::fs::read_to_string(first.join("crates/is-wsl-0.4.0/.cargo-checksum.json"))
            .expect("laid"),
        "{\"files\":{},\"package\":\"173609498df190136aa7dea1a91db051746d339e18476eed5ca40521f02d7aa5\"}"
    );
    let manifest =
        std::fs::read_to_string(first.join("crates/is-wsl-0.4.0/Cargo.toml")).expect("laid");
    assert!(
        manifest.contains("name = \"is-wsl\"") && manifest.contains("version = \"0.4.0\""),
        "{manifest}"
    );
    assert_eq!(
        std::fs::read_to_string(first.join("home/config.toml")).expect("laid"),
        "[source.crates-io]\nreplace-with = \"atomos\"\n\n\
         [source.atomos]\ndirectory = \"crates\"\n\n[net]\noffline = true\n"
    );
    assert!(!laying(&first).exists());

    let gone = registry_serving(BTreeMap::new());
    let second = workspace.path().join("second");
    ecosystem::cargo(
        (&cache, &|url, largest| gone.fetch(url, largest)),
        PARITY_LOCK.as_bytes(),
        CRATES,
        &second,
    )
    .expect("supplied from the cache");
    assert_eq!(gone.asked.load(Ordering::SeqCst), 0);
    assert_eq!(
        std::fs::read_to_string(second.join("crates/is-wsl-0.4.0/Cargo.toml")).expect("laid"),
        manifest
    );
}

/// Verifies: REQ-ECOSYSTEM-9, REQ-ECOSYSTEM-11. Technique: fault-injection
/// -- a lock with a git dependency, one that is no lock, a crate served
/// with a byte changed, and one whose bytes its checksum pins but which is
/// no crate. Oracle: specification -- decision 0326 point 21: a refused
/// lock fetches nothing, and a crate that is not the file pinned, or that
/// does not unpack, lays nothing.
#[test]
fn a_refused_lock_fetches_nothing_and_a_crate_that_does_not_unpack_lays_nothing() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let served = registry_serving(crates_io());
    let git = PARITY_LOCK.replace(
        "name = \"path-dedot\"\nversion = \"4.0.1\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"03351d0f1c066c114015408dc6a3e101f080fc03ef9d8d799aa58ec760cac5a6\"\n",
        "name = \"path-dedot\"\nversion = \"4.0.1\"\n\
         source = \"git+https://github.com/magiclen/path-dedot#c0ffee\"\n",
    );
    let into = workspace.path().join("laid");
    let error = ecosystem::cargo(
        (&Cache::none(), &|url, largest| served.fetch(url, largest)),
        git.as_bytes(),
        CRATES,
        &into,
    )
    .expect_err("refused");
    assert!(
        atomos_error::said(&error).contains("path-dedot 4.0.1: it names version control"),
        "{}",
        atomos_error::said(&error)
    );
    let error = ecosystem::cargo(
        (&Cache::none(), &|url, largest| served.fetch(url, largest)),
        b"[metadata]\n",
        CRATES,
        &into,
    )
    .expect_err("refused");
    assert!(matches!(&error, Error::Unread(_)));
    assert!(
        atomos_error::said(&error).starts_with("the project's Cargo.lock: "),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(served.asked.load(Ordering::SeqCst), 0);

    let mut files = crates_io();
    let changed = format!("{CRATES}/once_cell/once_cell-1.21.3.crate");
    files.get_mut(&changed).expect("served").push(0);
    let served = registry_serving(files);
    let error = ecosystem::cargo(
        (&Cache::none(), &|url, largest| served.fetch(url, largest)),
        PARITY_LOCK.as_bytes(),
        CRATES,
        &into,
    )
    .expect_err("refused");
    assert!(
        matches!(&error, Error::Mismatched { entry, .. } if entry == "once_cell 1.21.3"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!into.exists() && !laying(&into).exists(), "nothing laid");

    let bogus = b"not a crate".to_vec();
    let lock = PARITY_LOCK.replace(
        "03351d0f1c066c114015408dc6a3e101f080fc03ef9d8d799aa58ec760cac5a6",
        &atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bogus)),
    );
    let mut files = crates_io();
    files.insert(format!("{CRATES}/path-dedot/path-dedot-4.0.1.crate"), bogus);
    let served = registry_serving(files);
    let error = ecosystem::cargo(
        (&Cache::none(), &|url, largest| served.fetch(url, largest)),
        lock.as_bytes(),
        CRATES,
        &into,
    )
    .expect_err("refused");
    assert!(
        matches!(
            &error,
            Error::Unpacked { entry, source: atomos_ecosystem::cargo::Unpacked::Unreadable(_) }
                if entry == "path-dedot 4.0.1"
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!into.exists() && !laying(&into).exists(), "nothing laid");
}

/// Verifies: REQ-ECOSYSTEM-11. Technique: fault-injection -- while the
/// crates are fetched, a file put where the folder of the crates goes, and
/// a folder where Cargo's configuration goes. Oracle: specification --
/// decision 0326 point 21: a supply is laid whole or not at all, the place
/// that could not be written named.
#[test]
fn a_crate_that_cannot_be_written_is_said_by_its_place_and_nothing_laid() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let served = registry_serving(crates_io());
    let into = workspace.path().join("laid");
    let crates = laying(&into).join("crates");
    let error = ecosystem::cargo(
        (&Cache::none(), &|url, largest| {
            // Before any crate is written: the folder's place is a file.
            if !crates.exists() {
                std::fs::write(&crates, b"").expect("a file in the way");
            }
            served.fetch(url, largest)
        }),
        PARITY_LOCK.as_bytes(),
        CRATES,
        &into,
    )
    .expect_err("not laid");
    assert!(
        matches!(&error, Error::Unlaid { path, .. } if *path == crates),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!into.exists() && !laying(&into).exists(), "nothing laid");

    let configuration = laying(&into).join("home/config.toml");
    let error = ecosystem::cargo(
        (&Cache::none(), &|url, largest| {
            std::fs::create_dir_all(&configuration).expect("a folder in the way");
            served.fetch(url, largest)
        }),
        PARITY_LOCK.as_bytes(),
        CRATES,
        &into,
    )
    .expect_err("not laid");
    assert!(
        matches!(&error, Error::Unlaid { path, .. } if *path == configuration),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!into.exists() && !laying(&into).exists(), "nothing laid");
}

/// Verifies: REQ-ECOSYSTEM-11. Technique: partition -- each variable the
/// Cargo Book's "Environment Variables" names for its home and the
/// network. Oracle: specification -- decision 0326, "The network".
#[test]
fn cargo_runs_offline_from_the_home_atomos_laid() {
    assert_eq!(
        ecosystem::cargo_environment(Path::new("/run/dependencies/cargo")),
        [
            ("CARGO_HOME", "/run/dependencies/cargo/home".to_owned()),
            ("CARGO_NET_OFFLINE", "true".to_owned()),
        ]
    );
}

/// Verifies: REQ-ECOSYSTEM-14. Technique: differential, fault-injection --
/// the toolchain's own Cargo and rustc against what atomos laid. Oracle:
/// reference -- Cargo builds a small project of real crates from the
/// directory source atomos laid, `--locked --offline`, in namespaces of its
/// own whose network has no interface up, and the program says what its
/// crates make it say. Its breakers: one crate's folder taken out, which
/// Cargo has from nowhere; and one crate's checksum file naming another
/// checksum than the lock's, which Cargo refuses. A file of a crate changed
/// in place Cargo would build without a word (measurement 0399): the
/// command's sandbox shows the crates read-only, which the engine's sandbox
/// tests hold.
#[test]
#[ignore = "an oracle: needs cargo, rustc and cc, and unshare, and the mechanism stage runs it"]
fn cargo_builds_a_real_rust_project_without_a_network_from_what_atomos_laid() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let laid = workspace.path().join("cargo");
    let served = registry_serving(crates_io());
    ecosystem::cargo(
        (&Cache::none(), &|url, largest| served.fetch(url, largest)),
        PARITY_LOCK.as_bytes(),
        CRATES,
        &laid,
    )
    .expect("supplied");
    let project = workspace.path().join("parity");
    std::fs::create_dir_all(project.join("src")).expect("made");
    for (file, text) in [
        ("Cargo.toml", PARITY_MANIFEST),
        ("Cargo.lock", PARITY_LOCK),
        ("src/main.rs", PARITY_PROGRAM),
    ] {
        std::fs::write(project.join(file), text).expect("written");
    }
    let once_cell = laid.join("crates/once_cell-1.21.3");
    let aside = laid.join("once_cell-1.21.3");

    let moved = |from: &Path, to: &Path| {
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(from),
            atomos_syscall_process::replacement::Name::path(to),
            atomos_syscall_process::replacement::Existing::Refused,
        )
    };
    moved(&once_cell, &aside).expect("taken out");
    let refused = cargo(&project, &laid, &["build", "--locked", "--offline"]);
    assert!(!refused.status.success(), "{}", told(&refused));
    moved(&aside, &once_cell).expect("laid again");
    let checksum = once_cell.join(".cargo-checksum.json");
    let kept = std::fs::read(&checksum).expect("laid");
    std::fs::write(
        &checksum,
        atomos_cargo::vendored::checksum_file(&"0".repeat(64)),
    )
    .expect("changed");
    let refused = cargo(&project, &laid, &["build", "--locked", "--offline"]);
    assert!(!refused.status.success(), "{}", told(&refused));
    assert!(
        told(&refused).contains("checksum for `once_cell v1.21.3` changed between lock files"),
        "{}",
        told(&refused)
    );
    std::fs::write(&checksum, &kept).expect("laid again");

    // Built, and run by Cargo itself, in the same namespaces.
    let ran = cargo(
        &project,
        &laid,
        &["run", "--locked", "--offline", "--quiet"],
    );
    assert!(ran.status.success(), "{}", told(&ran));
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "built for unix\n/a/c\n",
        "{}",
        told(&ran)
    );
}

/// What the toolchain's Cargo says when run with `arguments` in `project`,
/// with what [`ecosystem::cargo`] laid at `laid` -- in namespaces of its
/// own, user, network and process, with nothing of the test's environment
/// but the compiler beside Cargo and the environment a command's Cargo is
/// given ([`ecosystem::cargo_environment`]).
fn cargo(project: &Path, laid: &Path, arguments: &[&str]) -> std::process::Output {
    // The Cargo that runs this test: its own release's, with its rustc
    // beside it.
    let cargo = PathBuf::from(env!("CARGO"));
    let bound = atomos_testkit::timeout::Timeout::Build
        .duration()
        .as_secs()
        .to_string();
    let home = project.join("home");
    std::fs::create_dir_all(&home).expect("a home");
    atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "timeout",
            &bound,
        ])
        .arg(&cargo)
        .args(arguments)
        .env_clear()
        .envs(ecosystem::cargo_environment(laid))
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("RUSTC", cargo.with_file_name("rustc"))
        .env("LC_ALL", "C.UTF-8")
        .current_dir(project)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "unshare runs: util-linux's, which every Debian machine has: {}",
                atomos_error::said(&error)
            )
        })
}

/// Real modules as Go's module proxy serves them, which atomos-ecosystem's
/// own tests hold to Go's checksum database: the parity project's.
fn modules() -> BTreeMap<String, Vec<u8>> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-ecosystem/data/modules");
    [
        ("github.com/!one!of!one/xxhash/@v/v1.2.8", "xxhash-v1.2.8"),
        ("github.com/pkg/errors/@v/v0.9.1", "errors-v0.9.1"),
    ]
    .iter()
    .flat_map(|(at, file)| {
        ["zip", "mod"].map(|suffix| {
            (
                format!("https://proxy.golang.org/{at}.{suffix}"),
                std::fs::read(fixtures.join(format!("{file}.{suffix}")))
                    .expect("a fixture of the proxy"),
            )
        })
    })
    .collect()
}

/// The parity project's `go.mod`: two modules, one of a path with
/// capitals.
const PARITY_GO_MOD: &str = "module example.com/parity\n\ngo 1.21\n\nrequire (\n\
    \tgithub.com/OneOfOne/xxhash v1.2.8\n\tgithub.com/pkg/errors v0.9.1\n)\n";

/// The parity project's `go.sum`: the lines Go's checksum database
/// publishes for its modules.
const PARITY_GO_SUM: &str = "github.com/OneOfOne/xxhash v1.2.8 \
    h1:31czK/TI9sNkxIKfaUfGlU47BAxQ0ztGgd9vPyqimf8=\n\
    github.com/OneOfOne/xxhash v1.2.8/go.mod h1:eZbhyaAYD41SGSSsnmcpxVoRiQ/MPUTjUdIIOT9Um7Q=\n\
    github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n\
    github.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n";

/// The parity project's program: each module it requires used.
const PARITY_GO_PROGRAM: &str = "package main\n\nimport (\n\t\"fmt\"\n\n\
    \t\"github.com/OneOfOne/xxhash\"\n\t\"github.com/pkg/errors\"\n)\n\n\
    func main() {\n\tfmt.Printf(\"%016x\\n\", xxhash.Checksum64S(nil, 0))\n\
    \tfmt.Println(errors.Wrap(errors.New(\"odd\"), \"parity\"))\n}\n";

/// Verifies: REQ-ECOSYSTEM-13. Technique: state-transition -- an empty
/// cache, then the same project again with the proxy gone; and two
/// versions of one module whose `go.mod` is one file, as go-spew's v1.1.0
/// and v1.1.1 are. Oracle: specification -- the Go Modules Reference,
/// "Module proxies": each module's zip and `go.mod` under its escaped
/// path, each version's `.info` and each module's `list`; a file fetched
/// once and laid for every version it is; the second supply fetches
/// nothing.
#[test]
fn a_go_project_s_modules_are_laid_as_a_module_proxy_s_files() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let cache = Cache::at(workspace.path().join("cache")).expect("a usable cache");
    let files = modules();
    let served = registry_serving(files.clone());
    let first = workspace.path().join("first");
    // v0.9.0's `go.mod`, the very file v0.9.1's is, pinned by its hash.
    let summed = format!(
        "{PARITY_GO_SUM}github.com/pkg/errors v0.9.0/go.mod \
         h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n"
    );
    let supplied = ecosystem::go(
        (&cache, &|url, largest| served.fetch(url, largest)),
        (summed.as_bytes(), PARITY_GO_MOD.as_bytes()),
        &first,
    )
    .expect("supplied");
    assert_eq!(served.asked.load(Ordering::SeqCst), 4, "each file once");
    assert_eq!(supplied.downloads.len(), 5);
    assert_eq!(
        std::fs::read(first.join("github.com/pkg/errors/@v/v0.9.0.mod")).expect("laid"),
        files["https://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.mod"]
    );
    assert_eq!(supplied.findings, [], "Go has no install scripts");
    for (url, bytes) in &files {
        let file = url
            .strip_prefix("https://proxy.golang.org/")
            .expect("the proxy's");
        assert_eq!(&std::fs::read(first.join(file)).expect("laid"), bytes);
    }
    for (path, versions) in [
        ("github.com/!one!of!one/xxhash", &["v1.2.8"][..]),
        ("github.com/pkg/errors", &["v0.9.0", "v0.9.1"]),
    ] {
        for version in versions {
            assert_eq!(
                std::fs::read_to_string(first.join(format!("{path}/@v/{version}.info")))
                    .expect("laid"),
                format!("{{\"Version\":\"{version}\"}}\n")
            );
        }
        assert_eq!(
            std::fs::read_to_string(first.join(format!("{path}/@v/list"))).expect("laid"),
            format!("{}\n", versions.join("\n"))
        );
    }
    let gone = registry_serving(BTreeMap::new());
    ecosystem::go(
        (&cache, &|url, largest| gone.fetch(url, largest)),
        (PARITY_GO_SUM.as_bytes(), PARITY_GO_MOD.as_bytes()),
        &workspace.path().join("second"),
    )
    .expect("supplied from the cache");
    assert_eq!(gone.asked.load(Ordering::SeqCst), 0);
}

/// Verifies: REQ-ECOSYSTEM-12, REQ-ECOSYSTEM-13. Technique:
/// fault-injection -- a module served whose files are not those its `h1:`
/// pins, a `go.mod` that does not read, and a lock with a replacement
/// outside the tree. Oracle: specification -- decision 0326 point 21:
/// nothing from a file that is not the one pinned, and a refused lock
/// fetches nothing.
#[test]
fn a_module_that_is_not_the_files_pinned_or_a_refused_lock_lays_nothing() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let mut files = modules();
    let zip = "https://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.zip".to_owned();
    let other =
        files["https://proxy.golang.org/github.com/!one!of!one/xxhash/@v/v1.2.8.zip"].clone();
    files.insert(zip, other);
    let served = registry_serving(files);
    let into = workspace.path().join("laid");
    let error = ecosystem::go(
        (&Cache::none(), &|url, largest| served.fetch(url, largest)),
        (PARITY_GO_SUM.as_bytes(), PARITY_GO_MOD.as_bytes()),
        &into,
    )
    .expect_err("refused");
    assert!(
        matches!(&error, Error::Mismatched { entry, digest, .. }
            if entry == "github.com/pkg/errors v0.9.1"
                && digest == "h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4="),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!into.exists() && !laying(&into).exists(), "nothing laid");

    let served = registry_serving(modules());
    let error = ecosystem::go(
        (&Cache::none(), &|url, largest| served.fetch(url, largest)),
        (PARITY_GO_SUM.as_bytes(), b"require (\n"),
        &into,
    )
    .expect_err("refused");
    assert!(
        atomos_error::said(&error).starts_with("the project's go.sum and go.mod: "),
        "{}",
        atomos_error::said(&error)
    );
    let outside = format!("{PARITY_GO_MOD}replace github.com/pkg/errors => ../errors\n");
    let error = ecosystem::go(
        (&Cache::none(), &|url, largest| served.fetch(url, largest)),
        (PARITY_GO_SUM.as_bytes(), outside.as_bytes()),
        &into,
    )
    .expect_err("refused");
    assert!(matches!(&error, Error::Refused(_)));
    assert_eq!(served.asked.load(Ordering::SeqCst), 0);
}

/// Verifies: REQ-ECOSYSTEM-13. Technique: partition -- each variable `go
/// help environment` names for the proxy, the checksum database and the
/// toolchain. Oracle: specification -- decision 0326, "The network".
#[test]
fn go_runs_from_the_proxy_atomos_laid_and_asks_nothing_else() {
    assert_eq!(
        ecosystem::go_environment(Path::new("/run/dependencies/go")),
        [
            ("GOPROXY", "file:///run/dependencies/go".to_owned()),
            ("GOSUMDB", "off".to_owned()),
            ("GOTOOLCHAIN", "local".to_owned()),
        ]
    );
}

/// Verifies: REQ-ECOSYSTEM-14. Technique: differential, fault-injection --
/// Debian's Go, pinned (decision 0077), against what atomos laid. Oracle:
/// reference -- `go` builds a small project of real modules from the proxy
/// atomos laid, in namespaces of its own whose network has no interface
/// up, and the program says what its modules make it say. Its breakers:
/// one module's zip taken out, which `go` has from nowhere; and one whose
/// file inside is changed, which `go` refuses by `go.sum`.
#[test]
#[ignore = "an oracle: needs the pinned go, and unshare, and the mechanism stage runs it"]
fn the_go_command_builds_a_real_go_project_without_a_network_from_what_atomos_laid() {
    let workspace = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a workspace");
    let proxy = workspace.path().join("go");
    let served = registry_serving(modules());
    ecosystem::go(
        (&Cache::none(), &|url, largest| served.fetch(url, largest)),
        (PARITY_GO_SUM.as_bytes(), PARITY_GO_MOD.as_bytes()),
        &proxy,
    )
    .expect("supplied");
    let project = workspace.path().join("parity");
    std::fs::create_dir_all(&project).expect("made");
    for (file, text) in [
        ("go.mod", PARITY_GO_MOD),
        ("go.sum", PARITY_GO_SUM),
        ("main.go", PARITY_GO_PROGRAM),
    ] {
        std::fs::write(project.join(file), text).expect("written");
    }
    let errors = proxy.join("github.com/pkg/errors/@v/v0.9.1.zip");
    let kept = std::fs::read(&errors).expect("laid");

    std::fs::remove_file(&errors).expect("taken out");
    let refused = go(&project, &proxy, "missing", &["build", "-o", "parity", "."]);
    assert!(!refused.status.success(), "{}", told(&refused));
    // Its README's every byte flipped by one bit, the zip's own check of
    // each file's CRC-32 made to hold by writing the zip anew: what `go`
    // unpacks is another file than `go.sum` pins.
    std::fs::write(&errors, rewritten(&kept)).expect("changed");
    let refused = go(&project, &proxy, "changed", &["build", "-o", "parity", "."]);
    assert!(!refused.status.success(), "{}", told(&refused));
    assert!(
        told(&refused).contains("SECURITY ERROR"),
        "{}",
        told(&refused)
    );
    std::fs::write(&errors, &kept).expect("laid again");

    let built = go(&project, &proxy, "built", &["build", "-o", "parity", "."]);
    assert!(built.status.success(), "{}", told(&built));
    let ran = atomos_testkit::run::command(project.join("parity"))
        .output()
        .expect("the program runs");
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        // XXH64 of nothing, seed 0: the xxHash specification's own value.
        "ef46db3751d8e999\nparity: odd\n",
        "{}",
        told(&ran)
    );
}

/// `zip`, a module's zip, written anew with its `README.md`'s bytes each
/// flipped by a bit: a zip that reads, of other files.
fn rewritten(zip: &[u8]) -> Vec<u8> {
    let mut input = std::io::Cursor::new(zip);
    let archive =
        atomos_archive_read::zip::read(&mut input, &atomos_archive_read::limits::Limits::default())
            .expect("the module's zip reads");
    let mut writer =
        atomos_archive::zip::Writer::new(std::io::Cursor::new(Vec::new())).expect("a writer");
    for entry in &archive.entries {
        // Each file of the test's own module zip held alone, to its own
        // size: the input is the test's, and the budget refuses nothing.
        let mut contents = entry
            .contents(
                &mut input,
                &mut atomos_archive_read::limits::Budget::new(entry.size),
            )
            .expect("its file");
        if entry.name.ends_with("/README.md") {
            for byte in &mut contents {
                *byte ^= 1;
            }
        }
        writer
            .put(
                &atomos_archive::zip::Header::file(&entry.name),
                &mut contents.as_slice(),
                contents.len() as u64,
            )
            .expect("written");
    }
    writer.finish().expect("finished").into_inner()
}

/// The programs the Go oracle runs, as Debian's packages install them:
/// each must be in the pinned environment, so that a missing pin fails
/// rather than being masked by the machine's own.
const GO: &[&str] = &["/usr/bin/go"];

/// What `go` says when run with `arguments` in `project`, its proxy at
/// `proxy` and its own caches under `project/<run>` -- in namespaces of its
/// own, user, mount, network and process, with the pinned environment laid
/// over the machine's and the environment a command's `go` is given
/// ([`ecosystem::go_environment`]).
fn go(project: &Path, proxy: &Path, run: &str, arguments: &[&str]) -> std::process::Output {
    let environment = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT)
        .map_or_else(PathBuf::new, PathBuf::from);
    for pinned in GO {
        assert!(
            environment.join(pinned.trim_start_matches('/')).exists(),
            "{pinned} is not in the pinned environment {}: name its package in \
             ci/oracles/packages, and run `cargo xtask oracle update`",
            environment.display()
        );
    }
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; exec \"$@\"",
        atomos_testkit::oracle::laid_over()
    );
    let bound = atomos_testkit::timeout::Timeout::Build
        .duration()
        .as_secs()
        .to_string();
    // Each run's own caches, so that no run finds what another unpacked.
    let own = project.join(run);
    std::fs::create_dir_all(&own).expect("its caches' place");
    atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            &bound,
            "sh",
            "-c",
            &script,
            "oracle",
            "go",
        ])
        .args(arguments)
        .env_clear()
        .envs(ecosystem::go_environment(proxy))
        .env("HOME", &own)
        .env("GOPATH", own.join("path"))
        .env("GOCACHE", own.join("cache"))
        .env("GOFLAGS", "-modcacherw")
        .env("CGO_ENABLED", "0")
        .env("LC_ALL", "C.UTF-8")
        .current_dir(project)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "unshare runs: util-linux's, which every Debian machine has: {}",
                atomos_error::said(&error)
            )
        })
}
