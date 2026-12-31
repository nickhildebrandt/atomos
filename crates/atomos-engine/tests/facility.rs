// SPDX-License-Identifier: Apache-2.0

//! The build facility's engine half (decision 0056): an environment's
//! packages named from the verified indexes and held to; a pinned source
//! held to its project's signature, on OpenZFS's own list of checksums and
//! its release key (`fixtures/facility`, as `github.com/openzfs/zfs` and
//! `keyserver.ubuntu.com` serve them); a result kept and found again; and a
//! module signed with the db key, which every build has (Q-405).

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::facility::Release;
use atomos_engine::facility::{self, Recipes};
use atomos_engine::index::Catalogue;
use atomos_engine::openpgp::Keyring;
use atomos_engine::resolve::Universe;
use atomos_engine::store::{Cache, Retention, Unserved};
use atomos_engine::upstream::Unfetched;
use atomos_journal::event::inherited;
use atomos_journal::message::build::{RECIPE_AWAITED, RECIPE_BUILT, RECIPE_FROM_THE_CACHE};
use atomos_modulekit::facility::Package;
use atomos_modulekit::rootfs::Rootfs;
use atomos_recipe::source::Source;
use atomos_recipe::value::Moment;
use atomos_testkit::heard::{Heard, Told, listen};

/// OpenZFS 2.4.5's clear-signed list of checksums.
const CHECKSUMS: &[u8] = include_bytes!("fixtures/facility/zfs-2.4.5.sha256.asc");

/// The key OpenZFS signs its releases with, and its pin: the SHA-256 of
/// its key packet, as atomos-modules' `zfs` pins it.
const KEY: &[u8] = include_bytes!("fixtures/facility/release-key.asc");
const KEY_SHA256: &str = "c3afe03bcf03ee0aba1a211f4f2a9a7361471d58c40beea0d65cfbc72d27b787";

/// What the list names for the tarball.
const SHA256: &str = "d67b9492c4457e0825fe9265e5a5fd4d7563b0d0a75ca91e5bcf9674f1d3dfec";

/// When OpenZFS signed the list, as its signature says (`gpg
/// --list-packets`: created 1796332332): the moment a release of it is
/// held to, as atomos-modules' `zfs` hands it on.
const LISTED: &str = "2026-12-03T21:12:12Z";

/// [`LISTED`], read as a recipe's `released` is.
fn listed() -> Moment {
    Moment::try_from(LISTED.to_owned()).expect("a moment")
}

/// Requirement: the moment OpenZFS's source is held to is the one its
/// list's signature says -- what atomos-modules' `zfs` hands on as its
/// `SIGNED`, so that the build's verification of the list after the
/// release arrives holds (Q-277 as amended by decision 0300). Technique:
/// the real list read. Oracle: OpenZFS's own signature, by its pinned key.
#[test]
fn openzfs_s_list_was_signed_at_the_moment_its_source_is_held_to() {
    let keyring = Keyring::pinned(KEY, &[KEY_SHA256]).expect("the pinned key");
    let verified = atomos_engine::openpgp::verify(&keyring, CHECKSUMS, after_the_release())
        .expect("OpenZFS's own list");
    assert_eq!(verified.moments, [listed().seconds()]);
}

/// What fetches a file, given its address and the most it may be.
type Download = dyn Fn(&str, u64) -> Result<Vec<u8>, Unfetched> + Sync;

/// A day after the release was signed.
fn after_the_release() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_hours(498_984)
}

/// OpenZFS's release `name`, pinned as `sha256` and `size`, its list of
/// checksums by the key `key_sha256` pins, as the base line carries it.
fn pinned_source(name: &str, (sha256, size): (&str, u64), key_sha256: &str) -> Source {
    atomos_yaml::read(&format!(
        "url: https://example.org/{name}\nsha256: {sha256}\nsize: {size}\nchecksums:\n  \
         url: https://example.org/zfs-2.4.5.sha256.asc\n  key:\n    file: openzfs.asc\n    \
         sha256: {key_sha256}\n"
    ))
    .expect("a source")
}

fn the_release(sha256: &str, key_sha256: &str) -> Source {
    pinned_source("zfs-2.4.5.tar.gz", (sha256, 35_165_348), key_sha256)
}

/// `source`, released at `released`, with the key `KEY`.
fn keyed<'a>(source: &'a Source, released: &'a Moment) -> Release<'a> {
    Release {
        source,
        tag: "zfs-2.4.5",
        released,
        signer: Some(KEY),
        object: None,
    }
}

/// A catalogue line, as the build keeps an index: name, version,
/// architecture, checksum, file, size, installed size, pre-depends, depends,
/// provides, essential and priority -- `fields` the last three.
fn line(
    name: &str,
    version: &str,
    architecture: &str,
    depends: &str,
    (provides, essential, priority): (&str, &str, &str),
) -> String {
    let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(
        format!("{name} {version}").as_bytes(),
    ));
    format!(
        "{name}\t{version}\t{architecture}\t{sha256}\tpool/{name}_{version}.deb\t1\t1\t\t{depends}\t\
         {provides}\t{essential}\t{priority}\t\t\t\n"
    )
}

/// What most packages of an environment are: optional, providing nothing.
const OPTIONAL: (&str, &str, &str) = ("", "no", "optional");

/// What a root's packages are: required, and essential or not.
const REQUIRED: (&str, &str, &str) = ("", "no", "required");

/// A tree whose dpkg holds `installed`: each a name, an architecture and a
/// version.
fn with_dpkg_holding(installed: &[(&str, &str, &str)]) -> Rootfs {
    let status = installed.iter().fold(
        String::new(),
        |mut status, (name, architecture, version)| {
            let _ = write!(
                status,
                "Package: {name}\nStatus: install ok installed\nArchitecture: \
                 {architecture}\nVersion: {version}\n\n"
            );
            status
        },
    );
    let mut tree = Rootfs::new();
    tree.write("/var/lib/dpkg/status", status.as_bytes(), 0o644)
        .expect("written");
    tree
}

/// A db key and its self-signed certificate, both PEM, the key PKCS #8:
/// RSA-3072, for a month.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn db_key() -> (String, String) {
    use atomos_cryptography::certificate::Issuer;
    use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
    use atomos_cryptography::policy::keys::KeyKind;
    let key = PrivateKey::made(KeyKind::probe(Kind::Rsa(RsaBits::B3072))).expect("a key");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let now = i64::try_from(now).expect("in range");
    let certificate = atomos_pki::profile::issue(
        &atomos_pki::profile::Profile::SecureBootSigner { name: "db" },
        &key.public().expect("its public half"),
        Issuer::Itself(&key),
        now,
        now + 30 * 86_400,
    )
    .expect("signed");
    (
        key.pem().expect("PKCS #8").expose_secret().to_owned(),
        certificate.pem().expect("PEM"),
    )
}

/// What a build hands its recipes of `signing`: the way to its signer, and
/// what signs its modules -- the module certificate's SHA-256, as a build
/// whose plan has a step that signs asks the signer for it.
fn signed_by(
    signing: &atomos_engine::signing::Signing,
) -> (&atomos_engine::signing::Signing, Option<[u8; 32]>) {
    let certificate = signing.module_signer().expect("the module certificate");
    (signing, Some(certificate.fingerprint()))
}

fn package(catalogue: &Catalogue, name: &str, version: &str, architecture: &str) -> Package {
    Package {
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: architecture.to_owned(),
        sha256: catalogue
            .entry(name, version, architecture)
            .map_or_else(String::new, |entry| entry.sha256.clone()),
    }
}

#[test]
fn an_environment_is_debian_s_root_and_what_its_packages_need_from_the_lock_list_s_state() {
    // Q-400: no base image -- the root's essential and required packages,
    // and the recipe's with what they need, all from the verified indexes.
    let table = [
        line("libc6", "2.41-1", "amd64", "libgcc-s1", REQUIRED),
        line("libc6", "2.41-12", "amd64", "libgcc-s1", REQUIRED),
        line("libgcc-s1", "14.2.0-19", "amd64", "", REQUIRED),
        line("base-files", "13.8", "amd64", "", ("", "yes", "required")),
        line("mawk", "1.3.4", "amd64", "libc6", ("awk", "no", "required")),
        line(
            "gcc-14",
            "14.2.0-19",
            "amd64",
            "libc6, binutils | binutils-gold",
            OPTIONAL,
        ),
        line("binutils", "2.44-3", "amd64", "awk", OPTIONAL),
        line("make", "4.4.1-2", "amd64", "libc6", OPTIONAL),
        line("tzdata", "2025b", "all", "", OPTIONAL),
        line("unasked", "1", "amd64", "", OPTIONAL),
    ]
    .concat();
    let catalogue = Catalogue::of(
        &table,
        "debian",
        Some(atomos_engine::index::Component::Main),
    )
    .expect("a table");
    let universe = Universe::of(&catalogue);
    let names = ["gcc-14".to_owned(), "make".to_owned(), "tzdata".to_owned()];
    let packages = facility::packages(&catalogue, &universe, &names).expect("named");
    assert_eq!(
        packages,
        [
            package(&catalogue, "base-files", "13.8", "amd64"),
            package(&catalogue, "binutils", "2.44-3", "amd64"),
            package(&catalogue, "gcc-14", "14.2.0-19", "amd64"),
            package(&catalogue, "libc6", "2.41-12", "amd64"),
            package(&catalogue, "libgcc-s1", "14.2.0-19", "amd64"),
            package(&catalogue, "make", "4.4.1-2", "amd64"),
            package(&catalogue, "mawk", "1.3.4", "amd64"),
            package(&catalogue, "tzdata", "2025b", "all"),
        ],
        "the root at the archive's newest, the recipe's packages and what they need; `awk`, a \
         virtual package, by what provides it; nothing nobody asked for"
    );
    assert!(
        packages.iter().all(|package| !package.sha256.is_empty()),
        "each with the checksum its index names"
    );

    let refused = facility::packages(&catalogue, &universe, &["clang".to_owned()])
        .expect_err("a package no index names");
    assert!(refused.0.contains("asks for clang"), "{}", refused.0);
}

/// Requirement: a source whose project signs a list of checksums is held
/// to the list, by the key the line pins, before the release is fetched
/// (decision 0024; roadmap M24.2). Technique: error guessing over the
/// name, the hash, the pin, the key's file and the list. Oracle:
/// OpenZFS's own list and key.
#[test]
fn openzfs_s_list_of_checksums_names_its_release_under_its_key_and_nothing_else() {
    let now = after_the_release();
    assert!(
        facility::signed_for(&the_release(SHA256, KEY_SHA256), KEY, CHECKSUMS, now).is_ok(),
        "OpenZFS's own list, by OpenZFS's own key"
    );
    let refused = |pinned: Source, key: &[u8], checksums: &[u8], why: &str| {
        let refusal = facility::signed_for(&pinned, key, checksums, now).expect_err("refused");
        assert!(refusal.0.contains(why), "{why}: {}", refusal.0);
    };
    let named = |name: &str| pinned_source(name, (SHA256, 1), KEY_SHA256);
    refused(named("zfs-2.4.4.tar.gz"), KEY, CHECKSUMS, "does not name");
    let other = SHA256.replace('d', "e");
    refused(
        the_release(&other, KEY_SHA256),
        KEY,
        CHECKSUMS,
        "does not name",
    );
    refused(
        the_release(SHA256, &"0".repeat(64)),
        KEY,
        CHECKSUMS,
        "is not the key whose SHA-256 is",
    );
    // And a list that does not name the release says who signed it, by the
    // fingerprint that names the key -- a name, never a pin: SHA-1 vouches
    // for nothing, and a pin is sixty-four digits, which the source's
    // reader holds it to.
    refused(
        named("zfs-2.4.3.tar.gz"),
        KEY,
        CHECKSUMS,
        "signed by 4F3BA9AB6D1F8D683DC2DFB56AD860EED4598027",
    );
    refused(
        the_release(SHA256, KEY_SHA256),
        b"not a key",
        CHECKSUMS,
        "the release key atomos carries",
    );
    // A file holding the pinned key and another certificate is refused: the
    // other could sign by its own self-signatures (decision 0024).
    let mut signer = Keyring::default();
    signer
        .read(include_bytes!("fixtures/release/signer.asc"))
        .expect("a key");
    let signer = signer.pins().remove(0);
    refused(
        the_release(SHA256, &signer),
        include_bytes!("fixtures/release/signer-and-other.pgp"),
        CHECKSUMS,
        &format!("which atomos pins: the key file is to hold the pin {signer} alone, and holds"),
    );
    let changed = String::from_utf8_lossy(CHECKSUMS).replace("d67b", "d67c");
    refused(
        the_release(SHA256, KEY_SHA256),
        KEY,
        changed.as_bytes(),
        "the signed list of checksums",
    );
    // A source its project vouches for otherwise has no list to hold.
    let unsigned: Source = atomos_yaml::read(&format!(
        "url: https://example.org/a.tar\nsha256: {SHA256}\nsize: 1\nunsigned:\n  reason: none\n  \
         announced: https://example.org/news\n"
    ))
    .expect("a source");
    refused(unsigned, KEY, CHECKSUMS, "not a list of checksums");
}

#[test]
fn a_source_comes_from_the_store_or_is_fetched_and_held_to_its_signature_and_hash() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let cache = Cache::at(directory.path()).expect("a store");
    let now = after_the_release();
    let unasked = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        Err(Unfetched::from(atomos_oci::fetch::Error::Refused {
            url: url.to_owned(),
            status: 404,
        }))
    };

    // Kept: from the source store, nothing fetched.
    let small = atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"release"));
    let digest = atomos_oci::digest::Digest::read(&format!("sha256:{small}")).expect("a digest");
    cache
        .keep_file(Retention::Retained, &digest, b"release")
        .expect("kept");
    let listed = listed();
    // Pinned as what it is: its hash and its size, seven bytes.
    let small_release = pinned_source("zfs-2.4.5.tar.gz", (&small, 7), KEY_SHA256);
    assert_eq!(
        facility::source(
            &cache,
            (&unasked, &unasked),
            keyed(&small_release, &listed),
            now
        )
        .expect("kept"),
        b"release"
    );
    // Requirement: Q-307, every download -- a recipe's source the first
    // that is not Debian's -- from the one cache, `--fresh` included,
    // checked on every read. Technique: state transition (kept, fresh,
    // damaged) and fault injection. Oracle: the pin.
    let fresh = cache.clone().fresh();
    assert_eq!(
        facility::source(
            &fresh,
            (&unasked, &unasked),
            keyed(&small_release, &listed),
            now
        )
        .expect("kept, and a fresh build takes it"),
        b"release"
    );
    let kept = directory
        .path()
        .join("sources")
        .join(&small[..2])
        .join(&small[2..]);
    let mut damaged = std::fs::read(&kept).expect("kept");
    let last = damaged.len() - 1;
    damaged[last] ^= 0x01;
    std::fs::write(&kept, &damaged).expect("damaged");
    let refusal = facility::source(
        &fresh,
        (&unasked, &unasked),
        keyed(&small_release, &listed),
        now,
    )
    .expect_err("never served damaged: asked for again");
    assert!(refusal.0.contains("answered 404"), "{}", refusal.0);
    assert!(!kept.exists(), "the damaged file taken away");

    let refused = |download: &Download, pinned: Source, why: &str| {
        let fetch = |url: &str, limit: u64| download(url, limit);
        let refusal = facility::source(&cache, (&fetch, &fetch), keyed(&pinned, &listed), now)
            .expect_err("refused");
        assert!(refusal.0.contains(why), "{why}: {}", refusal.0);
    };
    refused(&unasked, the_release(SHA256, KEY_SHA256), "answered 404");
    // The list holds, and what comes as the release is not it.
    let answering = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        Ok(if url.ends_with(".sha256.asc") {
            CHECKSUMS.to_vec()
        } else {
            b"not the release".to_vec()
        })
    };
    refused(
        &answering,
        the_release(SHA256, KEY_SHA256),
        "is not the file asked for: its SHA-256 is",
    );
    // And a list that does not hold costs no download of the release.
    let forged = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        assert!(
            url.ends_with(".sha256.asc"),
            "{url} fetched past a list that does not hold"
        );
        Ok(String::from_utf8_lossy(CHECKSUMS)
            .replace("d67b", "d67c")
            .into_bytes())
    };
    refused(&forged, the_release(SHA256, KEY_SHA256), "the signed list");
}

/// The fixture release's archive at a forge's address of a commit, pinned
/// by `tree` and `content`, as a module's recipe pins edk2 and the
/// submodules it takes in (`atomos_modules::ovmf`).
fn committed_source(tree: &str, content: &str) -> Source {
    atomos_yaml::read(&format!(
        "url: https://example.org/archive/1.0.tar.gz\ncommit:\n  branch: master\n  commit: {}\n  \
         tree: {tree}\n  content: {content}\n  reason: the project signs no commit\n",
        "1".repeat(40)
    ))
    .expect("a source")
}

/// `source`, released at `released`, carrying no key and no tag object.
fn unkeyed<'a>(source: &'a Source, released: &'a Moment) -> Release<'a> {
    Release {
        source,
        tag: "1.0",
        released,
        signer: None,
        object: None,
    }
}

/// Requirement: a module's recipe takes a forge's archive of a commit on
/// the content it holds -- git's tree and atomos's canonical SHA-256 --
/// fetched once and kept in the source store by that content, an archive
/// made anew on each fetch having no bytes to keep it under, and refused
/// where either pin differs, where nothing answers or where it is no
/// archive (ovmfsipi: edk2 at the commit decision 0300's exception names).
/// Technique: one example asked twice, then of a store that answers
/// nothing, and a breaker per pin. Oracle: the fixture's content as `git
/// write-tree` and the canonical form computed apart name it
/// (`tests/release.rs`, 2026-12-24).
#[test]
fn a_commit_s_archive_is_taken_on_its_content_and_kept_by_it() {
    const TREE: &str = "09f0c5449f85bcb8986bc8dbe0f924cd7f9064dc";
    const CONTENT: &str = "79b8bb56ae9e8a95f61376858af01383ec516b8e435edb1c169b68735f68f948";
    const URL: &str = "https://example.org/archive/1.0.tar.gz";
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let cache = Cache::at(directory.path()).expect("a store");
    let archive = include_bytes!("fixtures/release/release-1.0.tar.gz");
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let answering = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        assert_eq!(url, URL, "the archive alone is fetched: no list beside it");
        asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(archive.to_vec())
    };
    let unasked = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        Err(Unfetched::from(atomos_oci::fetch::Error::Refused {
            url: url.to_owned(),
            status: 404,
        }))
    };
    let released = listed();
    let now = after_the_release();
    let pinned = committed_source(TREE, CONTENT);
    for _ in 0..2 {
        assert_eq!(
            facility::source(
                &cache,
                (&answering, &answering),
                unkeyed(&pinned, &released),
                now
            )
            .expect("the commit's content"),
            archive
        );
    }
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "fetched once, then taken from the store by its content"
    );
    assert_eq!(
        facility::source(
            &cache,
            (&unasked, &unasked),
            unkeyed(&pinned, &released),
            now
        )
        .expect("kept"),
        archive
    );
    let elsewhere = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let empty = Cache::at(elsewhere.path()).expect("a store");
    let refused = |source: &Source, why: &str| {
        let refusal = facility::source(
            &empty,
            (&answering, &answering),
            unkeyed(source, &released),
            now,
        )
        .expect_err("refused");
        assert!(refusal.0.contains(why), "{why}: {}", refusal.0);
    };
    let other_tree = "2".repeat(40);
    refused(
        &committed_source(&other_tree, CONTENT),
        &format!("holds the tree {TREE} with the content SHA-256 {CONTENT}"),
    );
    let other_content = "3".repeat(64);
    refused(
        &committed_source(TREE, &other_content),
        &format!("pins the tree {TREE} with {other_content}"),
    );
    let refusal = facility::source(
        &empty,
        (&unasked, &unasked),
        unkeyed(&pinned, &released),
        now,
    )
    .expect_err("nothing answers");
    assert!(refusal.0.contains("answered 404"), "{}", refusal.0);
    let garbled = |_: &str, _: u64| -> Result<Vec<u8>, Unfetched> { Ok(b"no archive".to_vec()) };
    let refusal = facility::source(
        &empty,
        (&garbled, &garbled),
        unkeyed(&pinned, &released),
        now,
    )
    .expect_err("no archive");
    assert!(
        refusal.0.contains("its content does not read"),
        "{}",
        refusal.0
    );
}

#[test]
fn a_result_is_kept_under_its_key_and_found_whole_or_not_at_all() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let cache = Cache::at(directory.path()).expect("a store");
    let mut result = Rootfs::new();
    result
        .write("/modules/zfs.ko", b"\x7fELF", 0o644)
        .expect("written");
    result.link("/usr/sbin/zfs", "zpool").expect("linked");
    let key = [7; 32];
    assert_eq!(
        facility::built(&cache, &key).err(),
        Some(Unserved::Absent),
        "nothing kept yet"
    );
    facility::keep(&cache, &key, (&result, &BTreeSet::new()));
    let found = facility::built(&cache, &key).expect("kept");
    assert_eq!(found.entries(), result.entries());
    assert!(
        found.changes().is_empty(),
        "nothing of it marked as changed"
    );
    cache
        .keep_recipe_result(&[8; 32], b"not a layer", &BTreeSet::new())
        .expect("kept");
    assert_eq!(
        facility::built(&cache, &[8; 32]).err(),
        Some(Unserved::Unreadable),
        "a layer that does not read"
    );
    // A store that keeps nothing keeps nothing, and says nothing of it.
    facility::keep(&Cache::none(), &key, (&result, &BTreeSet::new()));
    assert_eq!(
        Cache::at(directory.path())
            .map(Cache::fresh)
            .map(|fresh| facility::built(&fresh, &key).err())
            .ok(),
        Some(Some(Unserved::Unasked))
    );
}

/// The check a recipe's result is held to here: none.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the shape facility::recipe holds a result to"
)]
fn taken(_: &Rootfs) -> Result<(), atomos_modulekit::module::Error> {
    Ok(())
}

/// The variable that makes this test binary a build of the recipe test
/// below: the directory it builds in, its name and the recipe's key byte.
const BUILDER: &str = "ATOMOS_ENGINE_FACILITY_BUILDER";

/// One build of the recipe under `key` in the store at `directory`, as a
/// process of its own: it says it began building, waits for its standard
/// input to end before it builds, counts its build, and says where the
/// result came from.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
)]
fn a_builder(directory: &std::path::Path, name: &str, key: u8) {
    let cache = Cache::at(directory.join("cache")).expect("the store");
    let (_, made, ()) = facility::recipe(
        &cache,
        ("a recipe", &[key; 32]),
        || {
            std::fs::write(directory.join(format!("building-{name}")), b"").expect("said");
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new()).expect("told");
            let mut builds = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(directory.join("builds"))
                .expect("counted");
            std::io::Write::write_all(&mut builds, format!("{name}\n").as_bytes())
                .expect("counted");
            let mut result = Rootfs::new();
            result
                .write("/modules/zfs.ko", name.as_bytes(), 0o644)
                .expect("written");
            Ok(result)
        },
        taken,
    )
    .expect("a result");
    std::fs::write(
        directory.join(format!("made-{name}")),
        format!("{:?}", made.made()),
    )
    .expect("said");
}

/// Requirement: two builds that ask for one recipe at once build it once --
/// the second waits for the key and finds the result kept -- and a builder
/// killed while it holds the key holds nobody up: the one that waited
/// builds it. Technique: state transitions across processes of this test
/// binary, the waiter seen blocked on the key in the kernel's list of
/// locks, and the holder killed as a build is.
#[test]
fn two_builds_of_one_recipe_at_once_build_it_once_and_a_killed_builder_holds_nobody_up() {
    if let Some(given) = std::env::var_os(BUILDER) {
        let given = given.into_string().expect("ASCII");
        let mut fields = given.split('\n');
        let (Some(directory), Some(name), Some(key)) =
            (fields.next(), fields.next(), fields.next())
        else {
            panic!("{given}: a directory, a name and a key");
        };
        a_builder(
            std::path::Path::new(directory),
            name,
            key.parse().expect("a byte"),
        );
        return;
    }
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let at = directory.path();
    let builder = |name: &str, key: u8, told: std::process::Stdio| {
        atomos_testkit::run::command(std::env::current_exe().expect("this test"))
            .args([
                "--exact",
                "two_builds_of_one_recipe_at_once_build_it_once_and_a_killed_builder_holds_nobody_up",
                "--test-threads=1",
            ])
            .env(BUILDER, format!("{}\n{name}\n{key}", at.display()))
            .stdin(told)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("started")
    };
    let deadline =
        || std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
    let until = |what: &str, holds: &dyn Fn() -> bool| {
        let by = deadline();
        while !holds() {
            assert!(std::time::Instant::now() < by, "{what}");
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the builders' state read every 5 ms until it holds; the event it should wait on instead: the build's files and locks changed, watched by inotify"
            )]
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    // Blocked on a lock, as the kernel lists it: `<n>: -> FLOCK ... <pid> ...`.
    let blocked = |pid: u32| {
        std::fs::read_to_string("/proc/locks").is_ok_and(|locks| {
            locks.lines().any(|line| {
                let mut fields = line.split_whitespace().skip(1);
                fields.next() == Some("->")
                    && fields
                        .nth(3)
                        .is_some_and(|holder| holder == pid.to_string())
            })
        })
    };
    let said = |name: &str| std::fs::read_to_string(at.join(format!("made-{name}"))).ok();
    let builds = || std::fs::read_to_string(at.join("builds")).unwrap_or_default();

    // Killed while it builds: the one that waited for it builds the recipe.
    let mut first = builder("first", 1, std::process::Stdio::piped());
    until("the first began building", &|| {
        at.join("building-first").exists()
    });
    let second = builder("second", 1, std::process::Stdio::null());
    until("the second waits for the key", &|| blocked(second.id()));
    assert!(
        !at.join("building-second").exists(),
        "nor builds while it waits"
    );
    first.kill().expect("killed");
    let _ = first.wait().expect("ended");
    let ended = second.wait_with_output().expect("ended");
    assert!(ended.status.success(), "the second went on: {ended:?}");
    assert_eq!(said("second").as_deref(), Some("Built"));
    assert_eq!(said("first"), None, "the first was killed before it said");
    assert_eq!(builds(), "second\n", "built once, by the one that went on");

    // Two at once: the one that holds the key builds, the other finds it kept.
    let mut third = builder("third", 2, std::process::Stdio::piped());
    until("the third began building", &|| {
        at.join("building-third").exists()
    });
    let fourth = builder("fourth", 2, std::process::Stdio::null());
    until("the fourth waits for the key", &|| blocked(fourth.id()));
    drop(third.stdin.take());
    assert!(third.wait().expect("ended").success(), "the third built");
    let ended = fourth.wait_with_output().expect("ended");
    assert!(ended.status.success(), "the fourth went on: {ended:?}");
    assert_eq!(said("third").as_deref(), Some("Built"));
    assert_eq!(said("fourth").as_deref(), Some("Kept"));
    assert!(
        !at.join("building-fourth").exists(),
        "the fourth built nothing"
    );
    assert_eq!(builds(), "second\nthird\n", "each recipe built once");
    let found =
        facility::built(&Cache::at(at.join("cache")).expect("the store"), &[2; 32]).expect("kept");
    assert_eq!(found.read("/modules/zfs.ko"), Some(&b"third"[..]));
}

/// The message the build a test hands the facility says as it runs.
static BUILDING: atomos_catalogue::Entry = atomos_catalogue::Entry {
    id: "built-by-a-facility-test",
    category: atomos_catalogue::Category::Build,
    kind: atomos_catalogue::Kind::Information,
    known: atomos_catalogue::Known::Operation,
    subject: None,
    title: "A facility test's build ran",
    impact: None,
    explanation: atomos_catalogue::Explanation::Logged(&atomos_catalogue::journal::Logged {
        explanation: "The build a test of the recipe facility hands it says it ran.",
        remedy: "Nothing.",
        finding: None,
    }),
    message_id: Some(atomos_catalogue::journal::MessageId::new(
        0xd3b7_2c08_5e1f_4a69_9b40_e6c5_17a8_f2d3,
    )),
};

/// What a recipe was heard doing, in order: the `recipe` span begun and
/// ended, the build run, and the lines the facility said -- the wait for
/// another build's key, the result found or built -- each by a word, found
/// by its message.
fn told_of_the_recipe(heard: &Heard) -> Vec<&'static str> {
    heard
        .told()
        .iter()
        .filter_map(|told| match told {
            Told::Begun("recipe") => Some("enter recipe"),
            Told::Ended("recipe") => Some("exit recipe"),
            Told::Said(line) => [
                (&BUILDING, "build"),
                (&RECIPE_AWAITED, "waits"),
                (&RECIPE_FROM_THE_CACHE, "found"),
                (&RECIPE_BUILT, "built"),
            ]
            .into_iter()
            .find_map(|(message, word)| line.is(message).then_some(word)),
            Told::Begun(_) | Told::Ended(_) => None,
        })
        .collect()
}

/// A recipe's result.
fn result() -> Rootfs {
    let mut result = Rootfs::new();
    result
        .write("/modules/zfs.ko", b"\x7fELF", 0o644)
        .expect("written");
    result
}

/// Requirement: every recipe is timed whole, whatever module asks -- the
/// look, the build and the keeping inside the `recipe` span of a command's
/// timeline -- and a wait for another build's key is no part of it, so a
/// wait is never counted as building (roadmap M15.49). Technique: state
/// transitions -- nothing kept, then kept by another build that held the
/// key -- each recipe found or built once, its spans and lines heard in
/// order; a build that fails inside the span keeps nothing. Oracle: the
/// order the timeline's events and the log's lines must come in.
#[test]
fn a_recipe_is_timed_whole_once_its_key_is_held_and_a_wait_for_another_build_is_not() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let cache = Cache::at(directory.path()).expect("a store");
    // The build the facility runs, which says that it runs.
    let building = || {
        atomos_journal::event!(Info, &BUILDING, "build");
        Ok(result())
    };

    // Nothing kept: built, inside the span.
    let heard = listen();
    let built = facility::recipe(&cache, ("a recipe", &[5; 32]), building, taken);
    assert_eq!(
        built.map(|(_, made, ())| made).ok(),
        Some(facility::Found::Built(Unserved::Absent))
    );
    assert_eq!(
        told_of_the_recipe(&heard),
        ["enter recipe", "build", "built", "exit recipe"]
    );
    drop(heard);

    // Another build holds the key: the wait comes before the span, and the
    // result that build kept is found, inside it, and not built again.
    let heard = listen();
    let held = cache.recipe_making(&[6; 32]).expect("the key held");
    let found = std::thread::scope(|scope| {
        let asking = scope.spawn(inherited(|| {
            facility::recipe(&cache, ("a recipe", &[6; 32]), building, taken)
        }));
        let by = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
        assert!(
            heard.awaited(&RECIPE_AWAITED, |_| true, by),
            "the asking build waits"
        );
        assert_eq!(
            told_of_the_recipe(&heard),
            ["waits"],
            "nothing timed while it waits"
        );
        facility::keep(&cache, &[6; 32], (&result(), &BTreeSet::new()));
        drop(held);
        asking.join().expect("the asking build ended")
    });
    assert_eq!(
        found.map(|(_, made, ())| made).ok(),
        Some(facility::Found::Served)
    );
    assert_eq!(
        told_of_the_recipe(&heard),
        ["waits", "enter recipe", "found", "exit recipe"]
    );
    drop(heard);

    // A build that fails: its time inside the span all the same, nothing kept.
    let heard = listen();
    let failed = facility::recipe(
        &cache,
        ("a recipe", &[7; 32]),
        || {
            atomos_journal::event!(Info, &BUILDING, "build");
            Err(atomos_modulekit::module::Error::sandboxed(
                atomos_modulekit::module::ModuleId::new("recipe"),
                "building",
                atomos_modulekit::sandbox::Refusal("the compiler failed".to_owned()),
            ))
        },
        taken,
    );
    assert!(failed.is_err(), "the build's failure said");
    assert_eq!(
        told_of_the_recipe(&heard),
        ["enter recipe", "build", "exit recipe"]
    );
    assert_eq!(
        facility::built(&cache, &[7; 32]).err(),
        Some(Unserved::Absent),
        "a failed build keeps nothing"
    );
}

#[test]
fn builds_that_keep_one_key_at_once_leave_one_whole_result_and_nothing_aside() {
    // The acceptance tests share one store of recipe results: two of them
    // that build the same OpenZFS at once both keep it, and what is found
    // afterwards is the one or the other, whole.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let (one, other) = (
        Cache::at(directory.path()).expect("a store"),
        Cache::at(directory.path()).expect("the same store"),
    );
    let made = |byte: u8| {
        let mut result = Rootfs::new();
        result
            .write("/modules/zfs.ko", &vec![byte; 3 << 20], 0o644)
            .expect("written");
        result
    };
    let (first, second) = (made(1), made(2));
    let key = [5; 32];
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| facility::keep(&one, &key, (&first, &BTreeSet::new())));
            scope.spawn(|| facility::keep(&other, &key, (&second, &BTreeSet::new())));
        }
    });
    let found = facility::built(&Cache::at(directory.path()).expect("a store"), &key)
        .expect("one whole result");
    assert!(
        found.entries() == first.entries() || found.entries() == second.entries(),
        "the one or the other"
    );
    let aside = std::fs::read_dir(directory.path().join("recipes/staging"))
        .expect("the staging folder")
        .count();
    assert_eq!(aside, 0, "nothing left half-written");
}

/// An OpenPGP packet of `tag` (RFC 9580 section 4.2), its length in the
/// five-octet form, which holds any body.
fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0 | tag, 0xff];
    out.extend(u32::try_from(body.len()).expect("short").to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// `value` as an OpenPGP multiprecision integer: its length in bits, then
/// its bytes, with no leading zero.
fn mpi(value: &[u8]) -> Vec<u8> {
    let at = value
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(value.len());
    let value = &value[at..];
    let bits = value.first().map_or(0, |&first| {
        (value.len() - 1) * 8 + usize::try_from(8 - first.leading_zeros()).expect("a bit count")
    });
    let mut out = u16::try_from(bits).expect("short").to_be_bytes().to_vec();
    out.extend_from_slice(value);
    out
}

/// A vendor's key, an Ed25519 primary of version 4 made at `made`, from a
/// fixed seed: its key file, one public key packet, as a project publishes
/// it bare.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn vendor_key(signing: &atomos_cryptography::key::PrivateKey, made: u32) -> Vec<u8> {
    let point = signing
        .public()
        .and_then(|public| public.raw())
        .expect("its point");
    let mut body = vec![4];
    body.extend(made.to_be_bytes());
    // EdDSALegacy (22) on Ed25519's curve, its point prefixed 0x40: 263 bits.
    body.extend_from_slice(&[22, 9, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01]);
    body.extend(mpi(&[&[0x40], point.as_slice()].concat()));
    packet(6, &body)
}

/// A detached signature over `file`, made at `made` by `signing`, whose
/// key's fingerprint is `fingerprint`: SHA-256, its moment and its issuer
/// hashed (RFC 9580 section 5.2.4), `r` and `s` of Ed25519 over the digest.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn vendor_signature(
    signing: &atomos_cryptography::key::PrivateKey,
    fingerprint: &[u8],
    file: &[u8],
    made: u32,
) -> Vec<u8> {
    let mut hashed = vec![5, 2];
    hashed.extend(made.to_be_bytes());
    hashed.extend_from_slice(&[22, 33, 4]);
    hashed.extend_from_slice(fingerprint);
    let mut body = vec![4, 0x00, 22, 8];
    body.extend(u16::try_from(hashed.len()).expect("short").to_be_bytes());
    body.extend(hashed);
    let mut signed = file.to_vec();
    signed.extend_from_slice(&body);
    signed.extend_from_slice(&[0x04, 0xff]);
    signed.extend(u32::try_from(body.len()).expect("short").to_be_bytes());
    let digest = atomos_cryptography::digest::Sha2::Sha256.of(
        atomos_cryptography::digest::SignatureFormat::OpenPgp,
        &signed,
    );
    let value = signing.sign(&digest).expect("signed");
    let (r, s) = value.split_at(32);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&digest[..2]);
    body.extend(mpi(r));
    body.extend(mpi(s));
    packet(2, &body)
}

/// Requirement: a finished release is held to its key at the moment it
/// says it was released: one whose moment lies before its key was made is
/// refused, the release named by its address, as a signature made at a time
/// it cannot hold; the same release signed at the second its key was made,
/// or later within its life, is had (brief kernelfirmware2, item 3). A
/// pinned key's life is from its making to its revocation -- it signs on
/// its pin alone, whatever its own self-signatures say of its end (Q-283)
/// -- and a revocation ends it whatever the moment, so its making is the
/// one bound a moment can lie outside of. Technique: boundary values around
/// the key's making, through the build's own fetch. Oracle: RFC 9580 -- a
/// signature is no older than the key that makes it -- and the release's
/// address.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
#[test]
fn a_finished_release_whose_moment_lies_outside_its_key_s_life_is_refused_by_name() {
    const MADE: u32 = 1_793_491_200; // 2026-11-01T00:00:00Z, the key made.
    const WITHIN: u32 = 1_795_555_186; // 2026-11-24T21:19:46Z.
    const BEFORE: u32 = MADE - 1; // 2026-10-31T23:59:59Z.
    let signing = atomos_cryptography::key::PrivateKey::ed25519_from_seed(&[7; 32]).expect("a key");
    let key = vendor_key(&signing, MADE);
    let mut keyring = Keyring::default();
    keyring.read(&key).expect("a key file");
    let (fingerprint, pin) = (keyring.fingerprints().remove(0), keyring.pins().remove(0));
    let fingerprint_bytes =
        atomos_hexadecimal::decode_either_case::<Vec<u8>>(&fingerprint).expect("hex");
    let file = b"firmware-1/vendor.bin".to_vec();
    let finished = |released: &str| {
        atomos_recipe::finished::read(
            "vendor-firmware",
            &format!(
                "name: vendor-firmware\nversion: \"1\"\ntag: v1\nreleased: {released}\n\
                 licence:\n  expression: LicenseRef-vendor\n  verified_in: [LICENCE:1]\n\
                 texts: [LICENCE]\nsource:\n  url: https://example.org/vendor-firmware-1.tar\n  \
                 sha256: {}\n  size: {}\n  signature:\n    \
                 url: https://example.org/vendor-firmware-1.tar.sig\n    over: file\n    key:\n      \
                 file: vendor.asc\n      sha256: {pin}\nwatch:\n  github: vendor/firmware\n  \
                 fixes_in: series\ndirectory: firmware-1\nlays:\n  directories:\n    \
                 - from: [firmware]\n      to: /usr/lib/firmware\n      verified_in: [install.sh:1]\n",
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(&file)),
                file.len()
            ),
        )
        .expect("a finished release")
    };
    let had = |released: &str, made: u32| {
        let directory =
            tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        let release = finished(released);
        let signature = vendor_signature(&signing, &fingerprint_bytes, &file, made);
        let fetched = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
            Ok(
                if url.rsplit('/').next() == Some("vendor-firmware-1.tar.sig") {
                    signature.clone()
                } else {
                    file.clone()
                },
            )
        };
        facility::source(
            &cache,
            (&fetched, &fetched),
            Release {
                source: &release.source,
                tag: release.tag.as_str(),
                released: &release.released,
                signer: Some(&key),
                object: None,
            },
            after_the_release(),
        )
    };
    assert_eq!(
        had("2026-11-01T00:00:00Z", MADE).expect("signed as its key was made"),
        file
    );
    assert_eq!(
        had("2026-11-24T21:19:46Z", WITHIN).expect("signed within its key's life"),
        file
    );
    let refused = had("2026-10-31T23:59:59Z", BEFORE).expect_err("signed before its key");
    assert!(
        refused
            .0
            .starts_with("https://example.org/vendor-firmware-1.tar: ")
            && refused
                .0
                .ends_with(&format!("{fingerprint}: made at a time it cannot hold")),
        "{}",
        refused.0
    );
}

/// Requirement: a recipe's release is had by the one verifier whatever
/// its project's word is -- none, atomos's own SHA-256 alone; a tag the
/// line carries -- and refused where the line carries no key or tag object
/// the source names (decision 0300, roadmap M24.15). Technique: equivalence
/// partitioning over the kinds of authentication, through the build's own
/// facility. Oracle: the pin and the base line's files.
#[test]
fn a_release_is_had_by_its_kind_of_word_and_refused_where_the_line_carries_none() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let cache = Cache::at(directory.path()).expect("a store");
    let (key, certificate) = db_key();
    let signing = common::signing_with(&key, &certificate);
    let fetched = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        if url.ends_with("unsigned.tar.gz") {
            Ok(b"an unsigned release".to_vec())
        } else if url.ends_with("signed.tar") {
            Ok(b"a signed release".to_vec())
        } else if url.ends_with("signed.tar.sign") {
            Ok(b"no signature".to_vec())
        } else {
            Err(Unfetched::from(atomos_oci::fetch::Error::Refused {
                url: url.to_owned(),
                status: 404,
            }))
        }
    };
    let recipes = Recipes::new(&cache, signed_by(&signing), (&fetched, &fetched));
    let read = |yaml: String| -> Source { atomos_yaml::read(&yaml).expect("a source") };
    let released = Moment::try_from("2026-12-15T19:16:05Z".to_owned()).expect("a moment");

    // Unsigned: fetched and held to atomos's own SHA-256.
    let unsigned = read(format!(
        "url: https://example.org/unsigned.tar.gz\nsha256: {}\nsize: 19\nunsigned:\n  \
         reason: a test's\n  announced: https://example.org/news\n",
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"an unsigned release"))
    ));
    assert_eq!(
        recipes.source(&unsigned, ("1", &released)).expect("had"),
        b"an unsigned release"
    );

    // Signed by a key the line carries: the key is had, and what comes as
    // its signature is none, which the verifier refuses as such.
    let held = read(format!(
        "url: https://example.org/signed.tar\nsha256: {}\nsize: 16\nsignature:\n  \
         url: https://example.org/signed.tar.sign\n  over: file\n  key:\n    \
         file: linux-firmware.asc\n    \
         sha256: d519d920c4857d8abb61840f172dfcc77a07626deaff649c447e92f965377b25\n",
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"a signed release"))
    ));
    let refusal = recipes
        .source(&held, ("1", &released))
        .expect_err("no signature holds over it");
    assert!(
        refusal
            .0
            .starts_with("https://example.org/signed.tar: not a well-formed OpenPGP file"),
        "{}",
        refusal.0
    );

    // A tag the line carries, with its key: asked for, and not there.
    let tagged = read(zlib_rs_tagged("zlib-rs-v0.6.10.tag", "zlib-rs.asc"));
    let refusal = recipes
        .source(&tagged, ("v0.6.10", &released))
        .expect_err("not there");
    assert!(refusal.0.contains("answered 404"), "{}", refusal.0);

    // A key, and a tag object, the line does not carry.
    let unkeyed = read(zlib_rs_tagged("zlib-rs-v0.6.10.tag", "nobody.asc"));
    let refusal = recipes
        .source(&unkeyed, ("v0.6.10", &released))
        .expect_err("no key");
    assert!(
        refusal.0.contains("the line carries no key nobody.asc"),
        "{}",
        refusal.0
    );
    let untagged = read(zlib_rs_tagged("nobody.tag", "zlib-rs.asc"));
    let refusal = recipes
        .source(&untagged, ("v0.6.10", &released))
        .expect_err("no tag object");
    assert!(
        refusal.0.contains("the line carries no tag nobody.tag"),
        "{}",
        refusal.0
    );
}

/// zlib-rs's source as the base line pins it, its tag object's file and
/// its key's file named `tag` and `key`.
fn zlib_rs_tagged(tag: &str, key: &str) -> String {
    format!(
        "url: https://example.org/zlib-rs.tar.gz\nsha256: {SHA256}\nsize: 1\ntag:\n  \
         file: {tag}\n  \
         sha256: fae9268fa01eb586265bea6e271cb6cfe4658f062d2ced53ebbb390776b2bd16\n  \
         object: 42b1a7583a2825f8f218ca7b1968d381fa5df939\n  \
         commit: ead6f425b038de4a274cc51efafa9a968c5cc6cd\n  \
         tree: 8bd94526851939c162bc206a4b828baa2db373ae\n  key:\n    file: {key}\n    \
         sha256: 8ba57904854cdd2c682b37105f170447f24d684a1ef6b8f7d4ba9563ede37fae\n"
    )
}

#[test]
fn a_build_signs_its_modules_with_its_db_key() {
    let cache = Cache::none();
    let fetched = |_: &str, _: u64| -> Result<Vec<u8>, Unfetched> { Ok(Vec::new()) };
    let (key, certificate) = db_key();
    let signing = common::signing_with(&key, &certificate);
    let keyed = Recipes::new(&cache, signed_by(&signing), (&fetched, &fetched));
    assert!(
        keyed
            .sign_module(&atomos_testkit::machine_code::object_of_64_bits(b""))
            .is_ok_and(|module| module.ends_with(b"~Module signature appended~\n"))
    );
    assert_eq!(
        keyed.signed_by(),
        Some(atomos_cryptography::digest::content(
            &atomos_cryptography::certificate::Certificate::read_pem(certificate.as_bytes())
                .and_then(|certificate| certificate.der())
                .expect("DER")
        ))
    );
    // A module signed already is refused, as `sign-file` refuses one.
    let once = keyed
        .sign_module(&atomos_testkit::machine_code::object_of_64_bits(b""))
        .expect("signed");
    assert!(keyed.sign_module(&once).is_err(), "signed twice");
    // Said without the key.
    assert!(!format!("{keyed:?}").contains("PRIVATE"), "{keyed:?}");
    let refused = keyed
        .source(&the_release(SHA256, KEY_SHA256), ("zfs-2.4.5", &listed()))
        .expect_err("an empty list holds nothing");
    assert!(refused.0.contains("the signed list"), "{}", refused.0);
}

/// What the recipe found of the facility it was given, part by part, and
/// what the sandbox was asked to run.
static FOUND: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn say(what: impl Into<String>) {
    FOUND
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(what.into());
}

/// What was said since it was last asked.
fn said() -> Vec<String> {
    std::mem::take(
        &mut *FOUND
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// A module whose step builds from source as a recipe does: every part of
/// the facility asked once, and what each answered kept.
struct Recipe;

impl atomos_modulekit::module::Module for Recipe {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("recipe")
    }
    fn signs_kernel_modules(&self) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Recipe {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            atomos_modulekit::step::Step::new(
                atomos_modulekit::module::ModuleId::new("recipe"),
                "build from source",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .writes_anything()
            .bounded(atomos_modulekit::room::Room::mebibytes(64, 4096)),
        ])
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the step that builds as a recipe does runs the dpkg step and a recipe (§7a rule 17)"
    )]
    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        build: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        // A program run in the image, as a step that installs runs one.
        atomos_modulekit::packages::Installation::default()
            .installed(build.sandbox, build.image)
            .expect("ran");
        build
            .image
            .write("/recipe", b"installed", 0o644)
            .expect("written");
        let Some(facility) = build.sandbox.facility() else {
            say("no facility");
            return Ok(());
        };
        let packages = facility.packages(&["make".to_owned()]).expect("named");
        say(format!("{} packages", packages.len()));
        // The environment as the recipe installs it: what was named.
        let tree = with_dpkg_holding(
            &packages
                .iter()
                .map(|package| {
                    (
                        package.name.as_str(),
                        package.architecture.as_str(),
                        package.version.as_str(),
                    )
                })
                .collect::<Vec<_>>(),
        );
        kept_environments(facility, &tree);
        let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"release"));
        let source = facility
            .source(
                &pinned_source("release.tar.gz", (&sha256, 7), KEY_SHA256),
                ("zfs-2.4.5", &listed()),
            )
            .expect("kept");
        say(String::from_utf8_lossy(&source).into_owned());
        let result = || {
            let mut result = Rootfs::new();
            result.write("/out", b"built", 0o644).expect("written");
            result
        };
        let (_, first) = facility
            .recipe(("the test's recipe", &[1; 32]), &mut || Ok(result()))
            .expect("built");
        say(format!("first: {first:?}"));
        let (found, again) = facility
            .recipe(("the test's recipe", &[1; 32]), &mut || {
                panic!("built again under a kept key")
            })
            .expect("kept");
        say(format!(
            "again: {again:?}, the same: {}",
            found.entries() == result().entries()
        ));
        say(format!(
            "signed: {:?}",
            facility
                .sign_module(&atomos_testkit::machine_code::object_of_64_bits(b""))
                .map(|module| module.ends_with(b"~Module signature appended~\n"))
        ));
        // What it builds: one of the recipes, its commands a grant's like
        // any other, built through the facility's door over the environment,
        // under its holder, dated as a run is.
        let recipe = atomos_modulekit::facility::Recipe {
            root: &tree,
            sources: &[],
            declared: &std::collections::BTreeMap::new(),
        };
        atomos_modulekit::recipes::XdpIngress {
            compiler: "clang-19",
            source: "s.c",
            object: "s.o",
        }
        .build(facility, &recipe)
        .expect("built");
        let environment = facility.environment();
        environment.fetch(&[]).expect("nothing to fetch");
        environment.running(&mut |_| {});
        say(format!(
            "environment: {:?} {:?} {}",
            environment.kept_packages(),
            environment.archives(),
            environment.facility().is_none()
        ));
        Ok(())
    }
}

/// What the facility says of the environment of `make`, held to the
/// packages the dpkg database of `tree` names: laid once, by the code
/// `laying` names, and then the one store's; a list beyond it refused, a
/// laying's failure said as it failed.
fn kept_environments(facility: &dyn atomos_modulekit::facility::Facility, tree: &Rootfs) {
    let status = tree.read("/var/lib/dpkg/status").expect("written").to_vec();
    let laid_with = |status: Vec<u8>| {
        move |into: &mut atomos_modulekit::build::Build<'_>,
              variant: atomos_modulekit::packages::Variant,
              names: &[String]|
              -> Result<(), atomos_modulekit::module::Error> {
            assert_eq!(variant, atomos_modulekit::facility::VARIANT);
            assert_eq!(names, ["make"]);
            into.image
                .write("/var/lib/dpkg/status", &status, 0o644)
                .expect("written");
            Ok(())
        }
    };
    let make = ["make".to_owned()];
    let laid = |laying: u8, lay: &atomos_modulekit::facility::Lay<'_>| {
        facility
            .kept_environment(
                (
                    &make,
                    &[(atomos_modulekit::module::ModuleId::new("apt"), [laying; 32])],
                ),
                lay,
            )
            .map(|(_, made)| made)
            .map_err(|error| atomos_error::said(&error))
    };
    say(format!(
        "environment: {:?}, then {:?}",
        laid(7, &laid_with(status.clone())),
        laid(7, &|_, _, _| panic!("laid again under a kept key"))
    ));
    let unasked =
        "Package: unasked\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n";
    let beyond = [&status[..], unasked.as_bytes()].concat();
    say(format!(
        "beyond: {:?}",
        laid(8, &laid_with(beyond)).map_err(|said| said.contains("holds unasked 1 (amd64)"))
    ));
    say(format!(
        "failed: {:?}",
        laid(9, &|_, _, _| {
            Err(atomos_modulekit::module::Error::Unsupported {
                module: atomos_modulekit::module::ModuleId::new("a-test"),
                problem: "the laying failed".to_owned(),
            })
        })
    ));
}

/// A sandbox that runs nothing, and says what it was asked to run, and
/// under whose grant.
struct Asked;

impl atomos_modulekit::sandbox::Sandbox for Asked {
    fn run(
        &self,
        _: &mut Rootfs,
        grant: &atomos_modulekit::sandbox::Grant,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        let commands = grant.commands();
        let environment = grant.variables();
        say(format!(
            "ran {} under {:?} dated {:?}",
            commands.concat().join(" "),
            grant.holder(),
            environment.get("SOURCE_DATE_EPOCH")
        ));
        Ok(())
    }

    fn build(
        &self,
        _: &atomos_modulekit::facility::Recipe<'_>,
        grant: &atomos_modulekit::sandbox::Grant,
    ) -> Result<Rootfs, atomos_modulekit::sandbox::Refusal> {
        say(format!(
            "built by {} under {:?} dated {:?}",
            grant.commands().concat().join(" "),
            grant.holder(),
            grant.variables().get("SOURCE_DATE_EPOCH")
        ));
        Ok(Rootfs::new())
    }
}

/// Where a build of the [`Recipe`] stands: its plan, a store with the
/// release in it, and the indexes.
struct Bench {
    registry: atomos_modulekit::registry::Registry,
    plan: atomos_engine::plan::Plan,
    directory: tempfile::TempDir,
    catalogue: Catalogue,
}

/// One test of the [`Recipe`] at a time: what it found is said to one list.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn bench() -> Bench {
    let registry = atomos_modulekit::registry::Registry::new(vec![Box::new(Recipe)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], true)
    })
    .expect("registers");
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let plan =
        atomos_engine::plan::derive(&config, &registry, &atomos_engine::plan::Auxiliary::new())
            .expect("a plan");
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let kept = atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"release"));
    Cache::at(directory.path())
        .expect("a store")
        .keep_file(
            Retention::Retained,
            &atomos_oci::digest::Digest::read(&format!("sha256:{kept}")).expect("a digest"),
            b"release",
        )
        .expect("kept");
    let table = [
        line("make", "4.4.1-2", "amd64", "libc6", OPTIONAL),
        line("libc6", "2.41-12", "amd64", "", REQUIRED),
        line("base-files", "13.8", "amd64", "", ("", "yes", "required")),
    ]
    .concat();
    Bench {
        registry,
        plan,
        directory,
        catalogue: Catalogue::of(
            &table,
            "debian",
            Some(atomos_engine::index::Component::Main),
        )
        .expect("a table"),
    }
}

#[test]
fn a_step_that_builds_from_source_is_given_the_facility_by_a_build_that_has_one() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Bench {
        registry,
        plan,
        directory,
        catalogue,
    } = bench();
    let cache = Cache::at(directory.path()).expect("a store");
    let fetched = |_: &str, _: u64| -> Result<Vec<u8>, Unfetched> { Ok(Vec::new()) };
    let (key, certificate) = db_key();
    let signing = common::signing_with(&key, &certificate);
    let recipes = Recipes::new(&cache, signed_by(&signing), (&fetched, &fetched));
    let universe = Universe::of(&catalogue);
    let supplies = atomos_engine::run::Supplies {
        catalogue: &catalogue,
        universe: &universe,
        fetch: &fetched,
        epoch: Some(1_796_256_000),
        admitted: None,
        recipes: Some(&recipes),
        downloads: None,
        usage: &atomos_cache::usage::Usage::new(),
    };
    let built = |supplies: Option<&atomos_engine::run::Supplies<'_>>| {
        let mut image = Rootfs::new();
        let report = atomos_engine::run::watched(
            &plan,
            &registry,
            &mut image,
            &atomos_modulekit::sources::Sources::new("/nonexistent"),
            (&Asked, supplies),
            (
                &Cache::none(),
                &atomos_engine::accounting::Accounting::of_the_clock_alone(
                    "a test that reads no step's cost",
                ),
            ),
            &atomos_engine::progress::Silent,
        )
        .expect("built");
        assert_eq!(image.read("/recipe"), Some(&b"installed"[..]));
        report
    };
    let report = built(Some(&supplies));
    noted_by_the_step_that_asked(&report.recipes);
    assert_eq!(recipes.asked(), []);
    assert_eq!(
        said(),
        [
            "ran /usr/bin/dpkg --audit under PackageModule dated Some(\"1796256000\")",
            "3 packages",
            "environment: Ok(Built), then Ok(Kept)",
            "beyond: Err(true)",
            "failed: Err(\"a-test: the laying failed\")",
            "release",
            "first: Built",
            "again: Kept, the same: true",
            "signed: Ok(true)",
            "built by env -C /source clang-19 -target bpf -mcpu=v3 -O2 -nostdinc -Wall -Wextra \
             -Werror -mllvm -no-stack-slot-sharing -c s.c -o /destination/s.o under BuildFacility \
             dated Some(\"1796256000\")",
            "environment: None None true",
        ]
    );
    // Without what one is made of, the step is given none: a build of no
    // such step, or a test's.
    let without = atomos_engine::run::Supplies {
        recipes: None,
        downloads: None,
        usage: &atomos_cache::usage::Usage::new(),
        ..supplies
    };
    built(Some(&without));
    built(None);
    assert_eq!(
        said(),
        [
            "ran /usr/bin/dpkg --audit under PackageModule dated Some(\"1796256000\")",
            "no facility",
            "ran /usr/bin/dpkg --audit under PackageModule dated None",
            "no facility"
        ]
    );
}

/// What the step of [`a_step_that_builds_from_source_is_given_the_facility_by_a_build_that_has_one`]
/// asked for, as `recipes` -- the run's report -- notes it, the step's own
/// as its record keeps it and nothing the build gave every step: each
/// environment and recipe made, then served (an environment refused for
/// its list, or whose laying failed, is no result).
fn noted_by_the_step_that_asked(recipes: &[Vec<facility::Asked>]) {
    let asked = |found| facility::Asked {
        what: "the test's recipe".to_owned(),
        digest: [1; 32],
        found,
    };
    let laid = recipes.iter().flatten().next().expect("asked");
    let environment = |found| facility::Asked {
        what: "the Debian environment (required, 3 packages)".to_owned(),
        digest: laid.digest,
        found,
    };
    assert_eq!(
        recipes,
        [vec![
            environment(facility::Found::Built(Unserved::Absent)),
            environment(facility::Found::Served),
            asked(facility::Found::Built(Unserved::Absent)),
            asked(facility::Found::Served)
        ]]
    );
}

#[test]
fn a_step_s_result_is_kept_apart_by_the_key_that_signed_it() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Bench {
        registry,
        plan,
        directory,
        catalogue,
    } = bench();
    let cache = Cache::at(directory.path()).expect("a store");
    let fetched = |_: &str, _: u64| -> Result<Vec<u8>, Unfetched> { Ok(Vec::new()) };
    let (key, certificate) = db_key();
    let signing = common::signing_with(&key, &certificate);
    let recipes = Recipes::new(&cache, signed_by(&signing), (&fetched, &fetched));
    let universe = Universe::of(&catalogue);
    let supplies = atomos_engine::run::Supplies {
        catalogue: &catalogue,
        universe: &universe,
        fetch: &fetched,
        epoch: Some(1_796_256_000),
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &atomos_cache::usage::Usage::new(),
    };
    said();
    // A step's result is kept under the certificate of the key that signed
    // it: never served to a build that signs with another key.
    let steps = cache.clone();
    let (other_key, other_certificate) = db_key();
    let other = common::signing_with(&other_key, &other_certificate);
    let otherwise = Recipes::new(&cache, signed_by(&other), (&fetched, &fetched));
    let reused = |recipes: &Recipes<'_>| {
        let mut image = Rootfs::new();
        let report = atomos_engine::run::watched(
            &plan,
            &registry,
            &mut image,
            &atomos_modulekit::sources::Sources::new("/nonexistent"),
            (
                &Asked,
                Some(&atomos_engine::run::Supplies {
                    recipes: Some(recipes),
                    downloads: None,
                    ..supplies
                }),
            ),
            (
                &steps,
                &atomos_engine::accounting::Accounting::of_the_clock_alone(
                    "a test that reads no step's cost",
                ),
            ),
            &atomos_engine::progress::Silent,
        )
        .expect("built");
        assert_eq!(image.read("/recipe"), Some(&b"installed"[..]));
        !report.reused.is_empty()
    };
    assert!(!reused(&recipes), "built, signed");
    assert!(said().contains(&"signed: Ok(true)".to_owned()));
    assert!(reused(&recipes), "the signed result again");
    assert!(!reused(&otherwise), "not the result the other key signed");
    assert!(said().contains(&"signed: Ok(true)".to_owned()));
    assert!(reused(&otherwise), "its own result again");
    assert!(reused(&recipes), "the first key's result, still kept");
    assert_eq!(said(), Vec::<String>::new(), "nothing ran again");
}

/// A module that signs a kernel module with the build's db key and lays it
/// into the image, as OpenZFS's does.
struct Signing;

impl atomos_modulekit::module::Module for Signing {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("signing")
    }
    fn signs_kernel_modules(&self) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Signing {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            atomos_modulekit::step::Step::new(
                atomos_modulekit::module::ModuleId::new("signing"),
                "Sign a kernel module",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(atomos_modulekit::effects::Place::path("/usr/lib/signed.ko"))
            .bounded(atomos_modulekit::room::Room::mebibytes(64, 4096)),
        ])
    }

    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        build: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        let facility = build.sandbox.facility().expect("a facility");
        let signed = facility
            .sign_module(&atomos_testkit::machine_code::object_of_64_bits(b""))
            .expect("signed");
        build
            .image
            .write("/usr/lib/signed.ko", &signed, 0o644)
            .expect("laid");
        Ok(())
    }
}

/// A module whose step, after [`Signing`]'s, makes something of what it
/// signed -- a copy here; an initramfs or an index of the modules in an
/// image.
struct Copying;

impl atomos_modulekit::module::Module for Copying {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("copying")
    }
    fn after(&self) -> &'static [atomos_modulekit::module::ModuleId] {
        const SIGNING: &[atomos_modulekit::module::ModuleId] =
            &[atomos_modulekit::module::ModuleId::new("signing")];
        SIGNING
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Copying {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            atomos_modulekit::step::Step::new(
                atomos_modulekit::module::ModuleId::new("copying"),
                "Copy the signed module",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads(atomos_modulekit::effects::Place::path("/usr/lib/signed.ko"))
            .writes(atomos_modulekit::effects::Place::path("/etc/copied.ko")),
        ])
    }

    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        build: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        let signed = build
            .image
            .read("/usr/lib/signed.ko")
            .expect("signed before")
            .to_vec();
        build
            .image
            .write("/etc/copied.ko", &signed, 0o644)
            .expect("copied");
        Ok(())
    }
}

/// Verifies: REQ-TEST-225. Technique: scenario -- one plan, whose step
/// that signs installs packages, built in one cache with one db key, then
/// another, then the first again. Oracle:
/// docs/build/cache.md: a result signed with one key is never served to a
/// build with another -- nor any result made after it, on a tree holding
/// what it signed (buildspeed-r2's key gap, D-20261229-1656): the copy each
/// image carries is of the module it signed itself.
#[test]
fn every_step_after_the_first_that_signs_is_kept_apart_by_the_key_that_signed() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Bench {
        directory,
        catalogue,
        ..
    } = bench();
    let registry = atomos_modulekit::registry::Registry::new(
        vec![Box::new(Signing), Box::new(Copying)],
        // The step that signs installs packages, as the one that builds
        // OpenZFS does: one that runs makes every later step run, so the
        // gap is the build with the first key again, served its signed
        // step and then a later one the other key's build kept.
        |module| {
            atomos_modulekit::registry::Derived::new(
                [1; 32],
                module == atomos_modulekit::module::ModuleId::new("signing"),
            )
        },
    )
    .expect("registers");
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let plan =
        atomos_engine::plan::derive(&config, &registry, &atomos_engine::plan::Auxiliary::new())
            .expect("a plan");
    let cache = Cache::at(directory.path()).expect("a store");
    let fetched = |_: &str, _: u64| -> Result<Vec<u8>, Unfetched> { Ok(Vec::new()) };
    let universe = Universe::of(&catalogue);
    let built = |signing: &atomos_engine::signing::Signing| {
        let recipes = Recipes::new(&cache, signed_by(signing), (&fetched, &fetched));
        let mut image = Rootfs::new();
        let report = atomos_engine::run::watched(
            &plan,
            &registry,
            &mut image,
            &atomos_modulekit::sources::Sources::new("/nonexistent"),
            (
                &Asked,
                Some(&atomos_engine::run::Supplies {
                    catalogue: &catalogue,
                    universe: &universe,
                    fetch: &fetched,
                    epoch: Some(1_796_256_000),
                    admitted: None,
                    recipes: Some(&recipes),
                    downloads: None,
                    usage: cache.usage(),
                }),
            ),
            (
                &cache,
                &atomos_engine::accounting::Accounting::of_the_clock_alone(
                    "a test that reads no step's cost",
                ),
            ),
            &atomos_engine::progress::Silent,
        )
        .expect("built");
        let signed = image.read("/usr/lib/signed.ko").expect("signed").to_vec();
        let copied = image.read("/etc/copied.ko").expect("copied").to_vec();
        (report.reused.len(), signed, copied)
    };
    let keyed = || {
        let (key, certificate) = db_key();
        common::signing_with(&key, &certificate)
    };
    let (one, other) = (keyed(), keyed());
    let (served, signed, copied) = built(&one);
    assert_eq!((served, &copied), (0, &signed), "built, its own copy");
    let (served, signed_otherwise, copied) = built(&other);
    assert_ne!(signed_otherwise, signed, "another key, another signature");
    assert_eq!(
        (served, &copied),
        (0, &signed_otherwise),
        "every step after the one that signs built again: the copy of its own module"
    );
    let (served, signed_again, copied) = built(&one);
    assert_eq!((served, &signed_again, &copied), (2, &signed, &signed));
}

/// Verifies: REQ-BUILD-785. Technique: metamorphic -- one plan built in one
/// cache with one db key, then with another. Oracle: relation (D16, the
/// coordinator's ruling R143-2): the step before the first that asks for a
/// signature depends on no key, so the second build is served it from the
/// cache and what it laid is the same bytes; the step that signs runs
/// again, its signature the other key's.
#[test]
fn a_step_before_the_first_signature_is_one_under_every_db_key() {
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Bench {
        directory,
        catalogue,
        ..
    } = bench();
    let registry = atomos_modulekit::registry::Registry::new(
        vec![Box::new(LayingBeforeSigning), Box::new(SigningAfter)],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let plan =
        atomos_engine::plan::derive(&config, &registry, &atomos_engine::plan::Auxiliary::new())
            .expect("a plan");
    let cache = Cache::at(directory.path()).expect("a store");
    let fetched = |_: &str, _: u64| -> Result<Vec<u8>, Unfetched> { Ok(Vec::new()) };
    let universe = Universe::of(&catalogue);
    let built = |signing: &atomos_engine::signing::Signing| {
        let recipes = Recipes::new(&cache, signed_by(signing), (&fetched, &fetched));
        let mut image = Rootfs::new();
        let report = atomos_engine::run::watched(
            &plan,
            &registry,
            &mut image,
            &atomos_modulekit::sources::Sources::new("/nonexistent"),
            (
                &Asked,
                Some(&atomos_engine::run::Supplies {
                    catalogue: &catalogue,
                    universe: &universe,
                    fetch: &fetched,
                    epoch: Some(1_796_256_000),
                    admitted: None,
                    recipes: Some(&recipes),
                    downloads: None,
                    usage: cache.usage(),
                }),
            ),
            (
                &cache,
                &atomos_engine::accounting::Accounting::of_the_clock_alone(
                    "a test that reads no step's cost",
                ),
            ),
            &atomos_engine::progress::Silent,
        )
        .expect("built");
        let laid = image.read("/etc/laid").expect("laid").to_vec();
        let signed = image.read("/usr/lib/signed.ko").expect("signed").to_vec();
        (report.reused.len(), laid, signed)
    };
    let keyed = || {
        let (key, certificate) = db_key();
        common::signing_with(&key, &certificate)
    };
    let (served, laid, signed) = built(&keyed());
    assert_eq!(served, 0, "nothing kept before");
    let (served, laid_otherwise, signed_otherwise) = built(&keyed());
    assert_eq!(served, 1, "the step before the signature, served");
    assert_eq!(laid_otherwise, laid, "what it laid, the same bytes");
    assert_ne!(signed_otherwise, signed, "another key, another signature");
}

/// A module whose step lays a file and asks for no signature, before
/// [`SigningAfter`]'s.
struct LayingBeforeSigning;

impl atomos_modulekit::module::Module for LayingBeforeSigning {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("laying")
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for LayingBeforeSigning {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            atomos_modulekit::step::Step::new(
                atomos_modulekit::module::ModuleId::new("laying"),
                "Lay a file",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(atomos_modulekit::effects::Place::path("/etc/laid")),
        ])
    }

    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        build: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        build
            .image
            .write("/etc/laid", b"laid before any signature", 0o644)
            .expect("laid");
        Ok(())
    }
}

/// [`Signing`]'s step, after [`LayingBeforeSigning`]'s.
struct SigningAfter;

impl atomos_modulekit::module::Module for SigningAfter {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("signing")
    }
    fn after(&self) -> &'static [atomos_modulekit::module::ModuleId] {
        const LAYING: &[atomos_modulekit::module::ModuleId] =
            &[atomos_modulekit::module::ModuleId::new("laying")];
        LAYING
    }
    fn signs_kernel_modules(&self) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(&Signing)
    }
}

#[test]
fn a_build_whose_every_step_is_kept_still_reaches_the_recipe_s_result() {
    // The step that built from source is served from the cache and runs no
    // recipe; what its result was made of is reached all the same, so that
    // a collection keeps the recipe's result for the next build whose step
    // runs again -- another db key, an earlier step changed.
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Bench {
        registry,
        plan,
        directory,
        catalogue,
    } = bench();
    let fetched = |_: &str, _: u64| -> Result<Vec<u8>, Unfetched> { Ok(Vec::new()) };
    let (key, certificate) = db_key();
    let signing = common::signing_with(&key, &certificate);
    let universe = Universe::of(&catalogue);
    said();
    let build = || {
        let cache = Cache::at(directory.path()).expect("a store");
        let recipes = Recipes::new(&cache, signed_by(&signing), (&fetched, &fetched));
        let report = atomos_engine::run::watched(
            &plan,
            &registry,
            &mut Rootfs::new(),
            &atomos_modulekit::sources::Sources::new("/nonexistent"),
            (
                &Asked,
                Some(&atomos_engine::run::Supplies {
                    catalogue: &catalogue,
                    universe: &universe,
                    fetch: &fetched,
                    epoch: Some(1_796_256_000),
                    admitted: None,
                    recipes: Some(&recipes),
                    downloads: None,
                    usage: cache.usage(),
                }),
            ),
            (
                &cache,
                &atomos_engine::accounting::Accounting::of_the_clock_alone(
                    "a test that reads no step's cost",
                ),
            ),
            &atomos_engine::progress::Silent,
        )
        .expect("built");
        (report.ran.len(), cache.used())
    };
    let (ran, first) = build();
    assert!(ran > 0, "built");
    let recipe = |used: &std::collections::BTreeSet<atomos_cache::usage::Reference>| {
        used.iter()
            .filter(|reference| reference.place == atomos_cache::places::RECIPES)
            .count()
    };
    // The recipe's result, and the environment the step asked the facility
    // for (`kept_environments`): each kept in the one store.
    assert_eq!(recipe(&first), 2, "both kept: {first:?}");
    let _ = said();
    let (ran, second) = build();
    assert_eq!(ran, 0, "every step from the cache");
    assert_eq!(said(), Vec::<String>::new(), "no recipe ran");
    assert_eq!(recipe(&second), 2, "and both reached: {second:?}");
}

/// What a step writes into an image, the first of a build of the recipes
/// alone: it runs, and builds nothing from source.
struct Marking;

impl atomos_modulekit::module::Module for Marking {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("marking")
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Marking {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            atomos_modulekit::step::Step::new(
                atomos_modulekit::module::ModuleId::new("marking"),
                "Mark the image",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(atomos_modulekit::effects::Place::path("/etc/marked")),
        ])
    }

    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        build: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        build
            .image
            .write("/etc/marked", b"yes", 0o644)
            .map_err(|source| {
                atomos_modulekit::module::Error::tree(
                    atomos_modulekit::module::ModuleId::new("marking"),
                    "marking",
                    source,
                )
            })
    }
}

/// The download the step that builds from source wants, pinned by the lock
/// list alone: nothing is fetched for it.
const COUNTRIES: atomos_modulekit::download::Wanted = atomos_modulekit::download::Wanted {
    name: "countries",
    template: "https://example.org/countries.csv.gz",
    most: 1 << 20,
    sha256: None,
    git: None,
    version: None,
    purl: None,
    carried: None,
    module: None,
};

/// A step that builds from source: one recipe, asked of the facility, which
/// keeps the file it builds by its hash and names it so in its result, and
/// the file the result names taken from the facility and laid into the
/// image -- or a build of it that fails.
struct Compiling {
    fails: bool,
}

impl atomos_modulekit::module::Module for Compiling {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("recipe")
    }
    fn signs_kernel_modules(&self) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Compiling {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            atomos_modulekit::step::Step::new(
                atomos_modulekit::module::ModuleId::new("recipe"),
                "Build from source",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(atomos_modulekit::effects::Place::path("/usr/lib/built"))
            .bounded(atomos_modulekit::room::Room::mebibytes(64, 4096))
            .with("fails", if self.fails { "yes" } else { "no" })
            .laying(COUNTRIES, "/usr/lib/built/countries.csv.gz", 0o644),
        ])
    }

    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        build: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        let facility = build.sandbox.facility().ok_or_else(|| {
            atomos_modulekit::module::Error::sandboxed(
                atomos_modulekit::module::ModuleId::new("recipe"),
                "building",
                atomos_modulekit::sandbox::Refusal("no facility".to_owned()),
            )
        })?;
        let (result, _) = facility.recipe(("the test's recipe", &[9; 32]), &mut || {
            if self.fails {
                return Err(atomos_modulekit::module::Error::sandboxed(
                    atomos_modulekit::module::ModuleId::new("recipe"),
                    "compiling",
                    atomos_modulekit::sandbox::Refusal("make: *** [all] Error 2".to_owned()),
                ));
            }
            facility
                .keep_file(&atomos_cryptography::digest::content(b"built"), b"built")
                .map_err(|refusal| {
                    atomos_modulekit::module::Error::sandboxed(
                        atomos_modulekit::module::ModuleId::new("recipe"),
                        "keeping",
                        refusal,
                    )
                })?;
            let mut result = Rootfs::new();
            result
                .write(
                    "/usr/lib/built",
                    &atomos_cryptography::digest::content(b"built"),
                    0o644,
                )
                .expect("written");
            Ok(result)
        })?;
        let named: [u8; 32] = result
            .read("/usr/lib/built")
            .and_then(|named| named.try_into().ok())
            .expect("the result names the file by its hash");
        let laid = facility.file(&named, 5).expect("the file kept");
        build
            .image
            .write("/usr/lib/built", &laid, 0o644)
            .map_err(|source| {
                atomos_modulekit::module::Error::tree(
                    atomos_modulekit::module::ModuleId::new("recipe"),
                    "laying",
                    source,
                )
            })
    }
}

/// A step after the last that builds from source, which a build of the
/// recipes alone never runs.
struct Sealing;

impl atomos_modulekit::module::Module for Sealing {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("sealing")
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for Sealing {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            atomos_modulekit::step::Step::new(
                atomos_modulekit::module::ModuleId::new("sealing"),
                "Seal the image",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(atomos_modulekit::effects::Place::path("/etc/sealed")),
        ])
    }

    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        _: &mut atomos_modulekit::build::Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        panic!("a step after the last that builds from source ran")
    }
}

/// The recipes of `gw` built alone by `modules` in `cache`, signed by
/// `signing`'s signer, its download pinned by the lock list it is held to --
/// or what failed, said with its causes.
fn recipes_alone(
    modules: Vec<Box<dyn atomos_modulekit::module::Module>>,
    cache: &Cache,
    signing: &atomos_engine::signing::Signing,
) -> Result<atomos_engine::build::Prebuilt, String> {
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let registry = atomos_modulekit::registry::Registry::new(modules, |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("registers");
    let sources = atomos_modulekit::sources::Sources::new("/nonexistent");
    let material = atomos_engine::material::Material::produced(
        &atomos_engine::material::Material::wanted(&config),
        &atomos_engine::material::Given::new(),
        signing,
    )
    .expect("material");
    let pin = atomos_modulekit::download::Pin {
        url: COUNTRIES.template.to_owned(),
        sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"DE,1.0.0.0")),
        size: 10,
    };
    let lock =
        atomos_engine::lock::Lock::default().downloading(vec![atomos_engine::lock::Download {
            name: COUNTRIES.name.to_owned(),
            pin,
            images: std::collections::BTreeSet::from(["gw".to_owned()]),
        }]);
    let prepared = atomos_engine::build::prepare(
        &atomos_modulekit::module::Asking::new(
            &config.clone().into(),
            &atomos_modulekit::proofs::Kept::new(),
        ),
        &registry,
        &sources,
        material,
        None,
        atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority)),
    )
    .expect("prepared")
    .locked(Some(atomos_engine::lock::Locking {
        at: None,
        lock,
        image: "gw".to_owned(),
        mode: atomos_engine::lock::Mode::Held,
    }));
    atomos_engine::build::recipes(
        (&config.clone().into(), &registry, &sources),
        (&atomos_modulekit::sandbox::Refusing, signing),
        cache,
        prepared,
        &atomos_engine::progress::Silent,
    )
    .map_err(|error| atomos_error::said(&error))
}

#[test]
fn the_recipes_alone_run_the_steps_through_the_last_that_builds_from_source_and_say_each() {
    // Technique: state transitions of the cache -- empty, holding the step
    // signed with this key, holding the recipe alone -- and a recipe that
    // fails, and a plan with no step that builds from source. Oracle:
    // `build::recipes`' documentation and the manual's "Its recipes alone".
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let cache = Cache::at(directory.path()).expect("a store");
    let (key, certificate) = db_key();
    let signing = common::signing_with(&key, &certificate);
    let modules = |fails| -> Vec<Box<dyn atomos_modulekit::module::Module>> {
        vec![
            Box::new(Marking),
            Box::new(Compiling { fails }),
            Box::new(Sealing),
        ]
    };
    let said = |prebuilt: &atomos_engine::build::Prebuilt| {
        let asked: Vec<(String, [u8; 32], facility::Found)> = (prebuilt.asked.iter())
            .map(|asked| (asked.what.clone(), asked.digest, asked.found))
            .collect();
        (prebuilt.steps, asked, prebuilt.kept.clone())
    };
    let recipe = |made| vec![("the test's recipe".to_owned(), [9; 32], made)];
    let built =
        recipes_alone(modules(false), &cache, &signing).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        said(&built),
        (2, recipe(facility::Found::Built(Unserved::Absent)), vec![])
    );
    // Its step's whole result in the cache, signed with this key: the
    // recipe is not asked again, and the step is said.
    let kept = recipes_alone(modules(false), &cache, &signing).expect("kept");
    let step = vec![(
        atomos_modulekit::module::ModuleId::new("recipe"),
        "Build from source".to_owned(),
    )];
    assert_eq!(said(&kept), (2, vec![], step));
    // Another key: the step runs again and finds the recipe kept.
    let (other_key, other_certificate) = db_key();
    let other = common::signing_with(&other_key, &other_certificate);
    let found = recipes_alone(modules(false), &cache, &other).expect("found");
    assert_eq!(said(&found), (2, recipe(facility::Found::Served), vec![]));
    // A recipe whose build fails fails the build, saying why.
    let fresh = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let why = recipes_alone(
        modules(true),
        &Cache::at(fresh.path()).expect("a store"),
        &signing,
    )
    .expect_err("failed");
    assert!(why.contains("compiling: make: *** [all] Error 2"), "{why}");
    // No step that builds from source: nothing runs.
    let none = recipes_alone(vec![Box::new(Marking), Box::new(Sealing)], &cache, &signing)
        .expect("nothing to build");
    assert_eq!(said(&none), (0, vec![], vec![]));
}

/// Requirement: the facility keeps a file a recipe hands it by its SHA-256
/// in the blob store the build has, and gives it back held to that hash and
/// its size; where the build keeps no store it holds it for the build
/// alone; where the recipes are served only it keeps none, said (the
/// coordinator's ruling of 2026-12-27, point 3: no second store).
/// Technique: equivalence partitioning -- a cache at a directory, none, and
/// one served only -- with a size and a hash that are not the file's.
/// Oracle: the file kept, and `Recipes::keep_file`'s documentation.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_file_kept_by_its_hash_is_given_back_held_to_its_hash_and_its_size() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let (key, certificate) = db_key();
    let signing = common::signing_with(&key, &certificate);
    let fetched = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        Err(Unfetched::from(atomos_oci::fetch::Error::Refused {
            url: url.to_owned(),
            status: 404,
        }))
    };
    let bytes = b"a firmware file";
    let sha256 = atomos_cryptography::digest::content(bytes);
    let other = atomos_cryptography::digest::content(b"another");
    let size = bytes.len() as u64;
    let at = Cache::at(directory.path()).expect("a store");
    let none = Cache::none();
    for cache in [&at, &none] {
        let recipes = Recipes::new(cache, signed_by(&signing), (&fetched, &fetched));
        assert_eq!(recipes.file(&sha256, size), None, "nothing kept yet");
        recipes.keep_file(&sha256, bytes).expect("kept");
        assert_eq!(recipes.file(&sha256, size).as_deref(), Some(&bytes[..]));
        assert_eq!(recipes.file(&sha256, size + 1), None, "of another size");
        assert_eq!(recipes.file(&other, size), None, "another hash");
    }
    // A store that cannot keep it refuses, naming the file: a result kept
    // after it would name a file the store never held.
    {
        use std::os::unix::fs::PermissionsExt as _;
        let unwritable =
            tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        let cache = Cache::at(unwritable.path()).expect("a store");
        let blobs = unwritable.path().join("blobs");
        std::fs::create_dir_all(&blobs).expect("its place");
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let recipes = Recipes::new(&cache, signed_by(&signing), (&fetched, &fetched));
        let refused = recipes.keep_file(&sha256, bytes).expect_err("not kept");
        assert!(
            refused.0.starts_with(&format!(
                "{}: not kept: ",
                atomos_hexadecimal::encode(sha256)
            )),
            "{}",
            refused.0
        );
        assert_eq!(recipes.file(&sha256, size), None, "nothing held instead");
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o700))
            .expect("writable again, to be taken away");
    }
    // Kept in the blob store itself: another build over it is given it.
    let again = Cache::at(directory.path()).expect("the store again");
    assert_eq!(
        Recipes::new(&again, signed_by(&signing), (&fetched, &fetched))
            .file(&sha256, size)
            .as_deref(),
        Some(&bytes[..])
    );
    std::fs::write(
        directory
            .path()
            .join(atomos_engine::store::RECIPES_SERVED_ONLY),
        b"",
    )
    .expect("the flag");
    let served = Cache::at(directory.path()).expect("served only");
    let recipes = Recipes::new(&served, signed_by(&signing), (&fetched, &fetched));
    assert_eq!(
        recipes.file(&sha256, size).as_deref(),
        Some(&bytes[..]),
        "what the recipes job kept is served"
    );
    let refused = recipes
        .keep_file(&other, b"another")
        .expect_err("kept by a test");
    assert!(
        refused
            .0
            .contains("served only and kept by the recipes job alone"),
        "{}",
        refused.0
    );
    assert_eq!(recipes.file(&other, 7), None, "nothing kept of it");
}

/// Requirement: what a recipe keeps while it is built -- the files its
/// result names by their hashes -- is used again whenever its result is
/// served, so that the build's root reaches them and they stay as long as
/// the result does (the coordinator's ruling of 2026-12-27, points 2 and 6;
/// review finding: a collection had taken the files no image of the last
/// hour took). Technique: state transition -- built and kept, then served
/// to another build. Oracle: the references the serving build notes.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn what_a_recipe_kept_while_it_was_built_is_used_again_with_its_result() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let part = b"a file of the result";
    let named = atomos_hexadecimal::encode(atomos_cryptography::digest::content(part));
    let digest = atomos_oci::digest::Digest::read(&format!("sha256:{named}")).expect("a digest");
    let reached = |cache: &Cache| {
        cache
            .used()
            .iter()
            .any(|reference| reference.place == "blobs" && reference.name == named)
    };
    let building = Cache::at(directory.path()).expect("a store");
    let (_, made, ()) = facility::recipe(
        &building,
        ("a recipe", &[3; 32]),
        || {
            building.keep_blob(&digest, part).expect("kept");
            let mut result = Rootfs::new();
            result
                .write("/manifest", named.as_bytes(), 0o644)
                .expect("written");
            Ok::<_, atomos_modulekit::module::Error>(result)
        },
        taken,
    )
    .expect("built");
    assert!(matches!(made, facility::Found::Built(_)), "{made}");
    let serving = Cache::at(directory.path()).expect("the store again");
    assert!(!reached(&serving), "nothing used yet");
    let (_, made, ()) = facility::recipe(
        &serving,
        ("a recipe", &[3; 32]),
        || -> Result<Rootfs, atomos_modulekit::module::Error> { panic!("built again") },
        taken,
    )
    .expect("served");
    assert_eq!(made, facility::Found::Served);
    assert!(reached(&serving), "{:?}", serving.used());
    // A recipe that kept nothing has no references, and is served alone.
    let plain = Cache::at(directory.path()).expect("the store again");
    let mut result = Rootfs::new();
    result.write("/out", b"built", 0o644).expect("written");
    facility::keep(&plain, &[4; 32], (&result, &BTreeSet::new()));
    let alone = Cache::at(directory.path()).expect("the store again");
    assert!(facility::built(&alone, &[4; 32]).is_ok(), "served");
    assert!(!reached(&alone), "{:?}", alone.used());
    // References the store of steps cannot keep cost at most the making
    // again of what a collection takes: said, and the result kept and
    // served all the same.
    {
        use std::os::unix::fs::PermissionsExt as _;
        let unwritable =
            tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
        // Opened first: a store makes its place when it opens.
        let cache = Cache::at(unwritable.path()).expect("a store");
        let steps = unwritable.path().join(atomos_cache::places::STEPS);
        std::fs::set_permissions(&steps, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let references = BTreeSet::from([atomos_cache::usage::Reference::new(
            atomos_cache::places::BLOBS,
            &named,
        )]);
        let log = atomos_testkit::heard::listen();
        facility::keep(&cache, &[5; 32], (&result, &references));
        let heard = log.heard();
        std::fs::set_permissions(&steps, std::fs::Permissions::from_mode(0o700))
            .expect("writable again, to be taken away");
        assert!(
            heard.iter().any(|(_, line)| line
                .contains("not kept, so a collection may take it before its result")),
            "{heard:?}"
        );
        let again = Cache::at(unwritable.path()).expect("the store again");
        assert!(facility::built(&again, &[5; 32]).is_ok(), "served");
        assert!(!reached(&again), "{:?}", again.used());
    }
}
