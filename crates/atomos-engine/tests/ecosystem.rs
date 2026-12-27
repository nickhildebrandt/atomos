// SPDX-License-Identifier: Apache-2.0

//! A project's dependencies supplied to its command (decision 0326 point 21,
//! roadmap M15.92): an npm project's packages read from its lock, fetched
//! once through the one cache and held to their hashes, laid where npm reads
//! them offline -- and npm itself, the pinned oracle, building a real
//! project from what atomos laid, in a namespace with no network.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_catalogue::Kind;
use atomos_ecosystem::Admitted;
use atomos_engine::ecosystem::{self, Error};
use atomos_engine::store::Cache;
use atomos_engine::upstream::Unfetched;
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
    let encoded = hex::encode(atomos_cryptography::digest::Pinned::read(pin).bytes());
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
    let encoded = hex::encode(sha256);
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
        use std::os::unix::fs::PermissionsExt as _;
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes its own store's blobs to provoke a refusal"
        )]
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let log = atomos_testkit::heard::listen();
        let supplied = ecosystem::npm(
            &cache,
            &|url, largest| served.fetch(url, largest),
            &parity_lock(),
            &Admitted::registry_alone(),
            &into,
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own store's blobs again"
        )]
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o700))
            .expect("its own again, to be removed");
        supplied.expect("not kept is no failure");
        let heard = log.heard();
        assert!(
            heard.iter().any(|(level, line)| {
                *level == tracing::Level::INFO
                && line.starts_with(
                    "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz: not kept, so fetched \
                     again next time: "
                )
                && line.contains("Permission denied")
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
    let heard = log.heard();
    assert!(
        heard
            .iter()
            .any(|(level, line)| *level == tracing::Level::INFO
                && line.starts_with(&format!(
                    "{}: a supply not finished is left, and the next one removes it: ",
                    laying(&into).display()
                ))
                && line.contains("Permission denied")),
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
             ci/oracles/packages, and run `cargo xtask oracles pin`",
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
