// SPDX-License-Identifier: Apache-2.0

//! OpenZFS built for real (decision 0054): a machine with a pool, built by
//! the engine with the module standard library, in the real build sandbox,
//! against Debian's own kernel headers and OpenZFS's own release -- and what
//! came out held to the tools that read it.
//!
//! - **The signature**, as the kernel reads it: the module's trailer split
//!   off, and the PKCS #7 in it believed by `openssl cms -verify` over the
//!   module, with the db certificate alone -- the independent reader -- and
//!   refused over the module with one bit changed.
//! - **The package**, as dpkg reads it: installed, every file of it listed.
//! - **The programs**, as the dynamic loader reads them: every library a
//!   program or a library of the package needs is one of its own or one of
//!   a package it depends on, asked of `readelf`.
//! - **Reproducibility**: a second build, in a store of its own, makes the
//!   same modules, byte for byte.
//! - **The results kept**: a build signed with another key, in the first
//!   store, runs the step again and is served every recipe it asks for, as
//!   its record says (REQ-ENGINE-13).
//!
//! The three builds stand on one state of the archive, the first build's,
//! taken by the lock list it leaves.
//!
//! Behind the `network` feature: it fetches a base image, Debian's packages
//! and OpenZFS's release. Each build takes minutes the first time. Like the
//! apt test, this binary is **both halves** -- run with the sentinel it is
//! the inside of a sandbox -- so it has a `main` rather than the usual
//! harness; and it asks `openssl` and `readelf`.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Xz;
use atomos_build_signer::Keys;
use atomos_build_signer::secure_boot::DbKey;
use atomos_debian::status;
use atomos_engine::build::{self, Assembled};
use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::signing::Signing;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sources::Sources;
use atomos_test_harness::{Threads, Trial};

mod common;

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// A machine with one pool: what gets OpenZFS.
const POOLED: &str = "target: vm\npools:\n  - name: data\n    \
                      disks: 1\n    capacity: 2GiB\n    datasets:\n      \
                      - name: srv\n        path: /srv\nacknowledge:\n  \
                      - warning: data-without-backup\n    because: a test of OpenZFS's build\n";

/// The kernel's trailer on a signed module.
const MAGIC: &[u8] = b"~Module signature appended~\n";

/// A db key and its self-signed certificate, in PEM: the key as PKCS #8,
/// as the build reads it; RSA-3072, for a month.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn db_key() -> (String, String) {
    use atomos_cryptography::certificate::Issuer;
    use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
    use atomos_cryptography::policy::keys::KeyKind;
    let key = PrivateKey::made(KeyKind::probe(Kind::Rsa(RsaBits::B3072))).expect("an RSA key");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let now = i64::try_from(now).expect("in range");
    let certificate = atomos_pki::profile::issue(
        &atomos_pki::profile::Profile::SecureBootSigner {
            name: "atomos test db",
        },
        &key.public().expect("its public half"),
        Issuer::Itself(&key),
        now,
        now + 30 * 86_400,
    )
    .expect("self-signed");
    (
        key.pem().expect("PKCS #8").expose_secret().to_owned(),
        certificate.pem().expect("PEM"),
    )
}

/// The signer of the test's own, on a thread: the db key `key`, whose
/// certificate is `certificate`, which signs the modules -- and no PCR
/// policy key, which no step of a build asks for.
fn signing_with(key: &str, certificate: &str) -> Signing {
    let db = DbKey::new(key, certificate).expect("a key and its certificate");
    let keys = Keys::new(
        Ok(db),
        Err("the test's signer holds no PCR policy key".to_owned()),
    );
    Signing::new(keys.on_a_thread().expect("a thread"))
}

/// `POOLED`, built with `signing` in a store and a sandbox under `at`, the
/// downloads shared under `downloads`, of the lock list `lock`: the
/// archive's state it names, or the archive as it is now where it names
/// none, the list the build leaves in [`Assembled::lock`].
fn built(at: &Path, downloads: &Path, signing: &Signing, lock: Lock) -> Assembled {
    let config = atomos_config::recommended::alone("pooled.atomos.yaml", "pooled", POOLED)
        .expect("it parses");
    let registry = atomos_modules::registry().expect("the standard library");
    for kept in ["blobs", "packages"] {
        std::fs::create_dir_all(downloads.join(kept)).expect("a place for the downloads");
        if !at.join(kept).exists() {
            std::os::unix::fs::symlink(downloads.join(kept), at.join(kept)).expect("linked in");
        }
    }
    let cache = Cache::at(at).expect("a store");
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        at.join("sandbox"),
        at.join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox");
    let locking = Locking {
        lock,
        at: None,
        image: "pooled".to_owned(),
        mode: Mode::Kept,
    };
    build::assemble_locked(
        (&config.clone().into(), &registry, &Sources::new(".")),
        (&sandbox, signing),
        &cache,
        (&atomos_engine::material::Given::new(), Some(locking)),
        &atomos_engine::progress::Silent,
        common::checked(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The one kernel's release, and the two modules it was given, decompressed.
fn modules(assembled: &Assembled) -> (String, Vec<(String, Vec<u8>)>) {
    let mut kernel = None;
    let mut found = Vec::new();
    for (path, entry) in assembled.rootfs.entries() {
        let Some(rest) = path.strip_prefix("usr/lib/modules/") else {
            continue;
        };
        let Some((release, name)) = rest.split_once("/extra/") else {
            continue;
        };
        let Content::File(compressed) = &entry.content else {
            continue;
        };
        kernel = Some(release.to_owned());
        let everything = Bounds {
            expanded_bytes: u64::MAX,
            memory_bytes: PRESET_MEMORY,
        };
        let module = decode(Xz::default(), compressed, everything).expect("compressed as xz");
        found.push((name.to_owned(), module));
    }
    (kernel.expect("a module in the kernel's tree"), found)
}

/// The module a signed module signs, and its PKCS #7: split along the
/// kernel's trailer, as `extract-module-sig` splits it.
fn split(signed: &[u8]) -> (&[u8], &[u8]) {
    let body = signed.strip_suffix(MAGIC).expect("the kernel's trailer");
    let (body, trailer) = body.split_at(body.len() - 12);
    assert_eq!(&trailer[..8], &[0, 0, 2, 0, 0, 0, 0, 0], "PKCS #7");
    let length = usize::try_from(u32::from_be_bytes(
        trailer[8..].try_into().expect("four bytes"),
    ))
    .expect("a length");
    body.split_at(body.len() - length)
}

/// Whether `openssl cms -verify` believes `pkcs7` over `module`, given the
/// certificate alone.
fn believed(at: &Path, module: &[u8], pkcs7: &[u8], certificate: &str) -> bool {
    for (name, bytes) in [
        ("module.ko", module),
        ("module.p7s", pkcs7),
        ("db.crt", certificate.as_bytes()),
    ] {
        std::fs::write(at.join(name), bytes).expect("written");
    }
    atomos_testkit::run::command("openssl")
        .args(["cms", "-verify", "-binary", "-inform", "DER", "-noverify"])
        .arg("-in")
        .arg(at.join("module.p7s"))
        .arg("-content")
        .arg(at.join("module.ko"))
        .arg("-certfile")
        .arg(at.join("db.crt"))
        .args(["-nointern", "-out", "/dev/null"])
        .output()
        .expect("openssl runs")
        .status
        .success()
}

#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // The program started again inside the sandbox, by its sentinel: a
    // child mode, no run of tests, its words the sandbox's own; every
    // other start is the harness's, which reads libtest's words.
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = std::path::PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_error::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    atomos_test_harness::main(Threads::Main, |_| {
        vec![Trial::test(
            "openzfs_is_built_for_the_image_s_kernel_signed_and_installed_the_same_twice",
            || {
                openzfs_is_built_for_the_image_s_kernel_signed_and_installed_the_same_twice();
                Ok(())
            },
        )]
    })
}

/// The claims, each an assertion: a failed one ends the test with what it
/// found.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn openzfs_is_built_for_the_image_s_kernel_signed_and_installed_the_same_twice() {
    let root = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let downloads = root.path().join("downloads");
    let (key, certificate) = db_key();
    let signing = signing_with(&key, &certificate);

    let first = root.path().join("first");
    std::fs::create_dir_all(&first).expect("a place");
    let started = std::time::Instant::now();
    let assembled = built(
        &first,
        &downloads,
        &signing,
        Lock::of(Vec::new(), Vec::new()),
    );
    println!("cold, a store of its own: {:.1?}", started.elapsed());
    // The archive's state the first build stood on, which the two after it
    // stand on too: a recipe's key holds its environment's packages, and the
    // archive moves on in the minutes between two builds (a run of
    // 2026-12-30 stood on two states, its record said).
    let lock = assembled
        .lock
        .clone()
        .expect("the lock list the build leaves");
    // The record names the environment each half was built in, beside the
    // results: laid, the store holding none -- a result the store keeps as
    // it keeps theirs (REQ-ENGINE-13).
    let environments: Vec<atomos_engine::facility::Found> = (assembled.steps().iter())
        .flat_map(|step| &step.recipes)
        .filter(|asked| asked.what.starts_with("the Debian environment"))
        .map(|asked| asked.found)
        .collect();
    assert_eq!(
        environments,
        [atomos_engine::facility::Found::Built(atomos_engine::store::Unserved::Absent); 2],
        "the userland's and the modules' environments"
    );
    let (kernel, modules) = modules(&assembled);
    assert_eq!(
        modules
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["spl.ko.xz", "zfs.ko.xz"]
    );
    believed_and_nothing_else(root.path(), &modules, &certificate);
    let (status, listed) = installed_by_dpkg(&assembled.rootfs, &kernel);
    every_library_is_depended_on(root.path(), &assembled.rootfs, &status, &listed);
    run_state_where_zed_s_unit_makes_room(&assembled.rootfs);

    // The same again, in a store of its own: the same modules.
    let second = root.path().join("second");
    std::fs::create_dir_all(&second).expect("a place");
    let started = std::time::Instant::now();
    let again = built(&second, &downloads, &signing, lock.clone());
    println!("cold again, another store: {:.1?}", started.elapsed());
    let (_, modules_again) = self::modules(&again);
    for ((name, once), (_, twice)) in modules.iter().zip(&modules_again) {
        assert!(once == twice, "{name} differs between two builds");
    }
    // And the same package, byte for byte: the SHA-256 the record names it
    // by is one a second build gives again, so a build from the record can
    // be held to it.
    let sha256 = recorded(&assembled);
    assert_eq!(
        recorded(&again),
        sha256,
        "the package differs between two builds"
    );

    // Another db key, in the first store: the step runs again, since what it
    // installs is signed by another key, and compiles nothing -- each result
    // is kept per kernel, whoever signs it, and served from the store: what
    // the build's record says of every recipe the step asked for, never a
    // time on a shared machine's clock (measuring-order item 2).
    let (key, other) = db_key();
    let another = signing_with(&key, &other);
    let started = std::time::Instant::now();
    let resigned = built(&first, &downloads, &another, lock);
    println!("the result kept, signed anew: {:.1?}", started.elapsed());
    every_recipe_served(&assembled, &resigned);
    for ((name, once), (_, again)) in modules.iter().zip(&self::modules(&resigned).1) {
        let ((body, pkcs7), (body_again, pkcs7_again)) = (split(once), split(again));
        assert!(
            body == body_again,
            "{name}: another module from the kept result"
        );
        assert!(pkcs7 != pkcs7_again, "{name}: not signed anew");
        assert!(
            believed(root.path(), body_again, pkcs7_again, &other),
            "{name}: not believed under the other certificate"
        );
    }
    // Modules signed anew are another package, and the record says so: its
    // SHA-256 is of the bytes dpkg installed, not of a name.
    assert_ne!(
        recorded(&resigned),
        sha256,
        "the same SHA-256 for other bytes"
    );
}

/// Every recipe the steps of `again` that ran asked for served from the
/// store, as its record says it ([`Assembled::steps`]) -- and some asked
/// for, by a step that ran: each one built named with why the store did not
/// serve it, beside the archive's state `before` and `again` stood on, which
/// a recipe's key holds by its environment's packages.
fn every_recipe_served(before: &Assembled, again: &Assembled) {
    let steps = again.steps();
    let asked: Vec<&atomos_engine::facility::Asked> =
        steps.iter().flat_map(|step| &step.recipes).collect();
    assert!(
        !asked.is_empty(),
        "no step that ran asked for a recipe: {:?}",
        steps
            .iter()
            .map(|step| (&step.summary, &step.outcome))
            .collect::<Vec<_>>()
    );
    let built: Vec<String> = asked
        .iter()
        .filter(|asked| asked.found != atomos_engine::facility::Found::Served)
        .map(|asked| format!("{}: {}", asked.what, asked.found))
        .collect();
    let state = |assembled: &Assembled| {
        atomos_engine::manifest::Archive::of(&assembled.upstream).and_then(|archive| archive.state)
    };
    assert!(
        built.is_empty(),
        "a kept result was built again: {}; the archive's state {:?}, then {:?}",
        built.join("; "),
        state(before),
        state(again)
    );
}

/// Each module's signature, as the kernel reads it, believed by OpenSSL over
/// the module and not over the module with one bit changed.
fn believed_and_nothing_else(at: &Path, modules: &[(String, Vec<u8>)], certificate: &str) {
    for (name, signed) in modules {
        let (module, pkcs7) = split(signed);
        assert!(
            module.starts_with(b"\x7fELF"),
            "{name}: the module before its signature"
        );
        assert!(
            believed(at, module, pkcs7, certificate),
            "{name}: OpenSSL does not believe its signature"
        );
        let mut changed = module.to_vec();
        changed[module.len() / 2] ^= 1;
        assert!(
            !believed(at, &changed, pkcs7, certificate),
            "{name}: a changed module is believed"
        );
    }
}

/// The package as the build's record names it: by the SHA-256 of the file
/// dpkg installed and the release it was built from, as no index names it
/// (Q-084) -- noted by the step that installed it, beside the tree.
fn recorded(assembled: &Assembled) -> String {
    let recorded = atomos_engine::manifest::installed(
        &assembled.rootfs,
        &atomos_engine::index::Catalogue::default(),
        &assembled.report.built,
    )
    .expect("dpkg's database reads");
    let ours = recorded
        .iter()
        .find(|package| package.name == "atomos-openzfs")
        .expect("recorded");
    assert!(
        ours.path.is_none()
            && ours
                .built_from
                .as_ref()
                .is_some_and(|source| source.starts_with("https://github.com/openzfs/zfs/")),
        "{ours:?}"
    );
    ours.sha256.clone().expect("named by its SHA-256")
}

/// The package, as dpkg lists it, and the kernel's own lists of modules:
/// dpkg's status and the package's list of its files.
fn installed_by_dpkg(image: &Rootfs, kernel: &str) -> (String, String) {
    let text = |path: &str| {
        String::from_utf8_lossy(image.read(path).unwrap_or_else(|| panic!("{path}"))).into_owned()
    };
    let status = text("/var/lib/dpkg/status");
    assert!(
        status.contains("Package: atomos-openzfs\nStatus: install ok installed\n"),
        "dpkg installed the package"
    );
    let listed = text("/var/lib/dpkg/info/atomos-openzfs.list");
    for path in [
        "/usr/sbin/zpool",
        "/usr/sbin/zfs",
        "/usr/sbin/zed",
        "/usr/sbin/zdb",
        "/usr/lib/systemd/system/zfs-zed.service",
        "/usr/lib/udev/rules.d/90-zfs.rules",
        &format!("/usr/lib/modules/{kernel}/extra/zfs.ko.xz"),
        // All that OpenZFS has, but its Python diagnostics and its test
        // suite (the owner, 2026-12-20).
        "/usr/sbin/zhack",
        "/usr/lib/x86_64-linux-gnu/security/pam_zfs_key.so",
        "/usr/lib/systemd/system-preset/50-zfs.preset",
        "/usr/lib/systemd/system-generators/zfs-mount-generator",
        "/usr/include/libzfs/libzfs.h",
        "/usr/share/man/man8/zpool.8",
        "/usr/share/man/man7/zfsprops.7",
        "/usr/share/zfs/compatibility.d/openzfs-2.4",
        "/usr/libexec/zfs/zpool.d/smart",
        "/usr/libexec/zfs/zpool_influxdb",
        "/etc/default/zfs",
    ] {
        assert!(
            listed.lines().any(|line| line == path),
            "{path} is not dpkg's"
        );
    }
    // Its manual pages are the package's, and dpkg leaves them out of the
    // image as every package's (D-20261227-2253-5).
    for page in [
        "/usr/share/man/man8/zpool.8",
        "/usr/share/man/man7/zfsprops.7",
    ] {
        assert!(!image.exists(page), "{page} is in the image");
    }
    // What the package leaves out, by the one list it is made by: no path
    // dpkg lists is one of them -- the Python diagnostics, make install's
    // unsigned modules, the initramfs generators' hooks, the PAM profile --
    // each by its exact place, so that a file of another name that only
    // contains one of theirs (the test suite's zarcstat_001_pos.ksh) is
    // the package's as it should be.
    for path in listed.lines() {
        if let Some(why) = atomos_modules::zfs::left_out(path.trim_start_matches('/')) {
            panic!("{path} is in the package, which leaves it out: {why}");
        }
    }
    assert!(
        text(&format!("/usr/lib/modules/{kernel}/modules.dep"))
            .contains("extra/zfs.ko.xz: extra/spl.ko.xz"),
        "depmod listed zfs and what it needs"
    );
    for absent in ["usr/bin/gcc", "usr/bin/make", "build", "out"] {
        assert!(
            !image.exists(&format!("/{absent}")),
            "the image has {absent}"
        );
    }
    (status, listed)
}

/// What OpenZFS keeps while it runs, where the build placed it
/// (`--runstatedir`): in `/run/zfs-zed`, the runtime directory systemd
/// makes for `zed` -- its process ID and its state compiled into `zed`, the
/// list its script stages.
fn run_state_where_zed_s_unit_makes_room(image: &Rootfs) {
    let holds = |path: &str, needle: &str| {
        let bytes = image.read(path).unwrap_or_else(|| panic!("{path}"));
        assert!(
            bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes()),
            "{path} does not name {needle}"
        );
    };
    holds("/usr/sbin/zed", "/run/zfs-zed/zed.pid");
    holds("/usr/sbin/zed", "/run/zfs-zed/zed.state");
    holds(
        "/usr/libexec/zfs/zed.d/history_event-zfs-list-cacher.sh",
        "FSLIST_TMP=\"/run/zfs-zed/zfs-list.cache@",
    );
}

/// The packages whose lists of files end in `/<library>`.
fn owners(image: &Rootfs, library: &str) -> Vec<String> {
    image
        .entries()
        .iter()
        .filter_map(|(path, entry)| {
            let package = path
                .strip_prefix("var/lib/dpkg/info/")?
                .strip_suffix(".list")?;
            let Content::File(list) = &entry.content else {
                return None;
            };
            String::from_utf8_lossy(list)
                .lines()
                .any(|line| line.ends_with(&format!("/{library}")))
                .then(|| package.split(':').next().unwrap_or_default().to_owned())
        })
        .collect()
}

/// Every library a program or a library of the package needs, as readelf
/// says it, is the package's own or a package's it depends on.
fn every_library_is_depended_on(at: &Path, image: &Rootfs, database: &str, listed: &str) {
    // Every package any alternative of its relationships names, as
    // atomos-debian reads dpkg's database (decision 0273): a version
    // constraint is no part of a name.
    let depended: BTreeSet<String> = status::read(database)
        .expect("dpkg's database reads")
        .into_iter()
        .find(|package| package.name == "atomos-openzfs")
        .expect("atomos-openzfs installed")
        .needs()
        .expect("its relationships read")
        .into_iter()
        .flat_map(|relation| relation.alternatives)
        .map(|alternative| alternative.name)
        .collect();
    let scratch = at.join("elf");
    for path in listed
        .lines()
        .filter(|path| path.starts_with("/usr/sbin/") || path.contains("/x86_64-linux-gnu/lib"))
    {
        let Some(Content::File(bytes)) = image.entry(path).map(|entry| &entry.content) else {
            continue;
        };
        if !bytes.starts_with(b"\x7fELF") {
            continue;
        }
        std::fs::write(&scratch, bytes).expect("written");
        let dynamic = atomos_testkit::run::command("readelf")
            .args(["--dynamic", "--wide"])
            .arg(&scratch)
            .output()
            .expect("readelf runs");
        for needed in String::from_utf8_lossy(&dynamic.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| line.split('[').nth(1)?.split(']').next())
        {
            let packages = owners(image, needed);
            assert!(
                packages
                    .iter()
                    .any(|package| package == "atomos-openzfs" || depended.contains(package)),
                "{path} needs {needed}, which {packages:?} ship and the package does not depend on"
            );
        }
    }
}
