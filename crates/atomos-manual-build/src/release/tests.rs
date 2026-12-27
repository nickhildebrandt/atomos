// SPDX-License-Identifier: Apache-2.0

//! The release module's tests, and a release made for them: a Debian
//! package laid out as `ci/release-package.sh` makes one -- `debian-binary`,
//! `control.tar` and `data.tar` in an `ar` archive (deb(5)) -- holding every
//! program of the release where the package installs it, each with the list
//! of the crates it is built from in `crates/`, as `release_crates` writes
//! it; a checkout of a release key of the test's own, made from a seed the
//! test holds; and what the signer's answer leaves beside the artefacts,
//! made by the signer's own writers.

use std::fmt::Write as _;
use std::path::Path;

use atomos_archive::tar::{Format, Header, Writer};
use atomos_cryptography::signature::SigningKey;
use atomos_release_record::checks::{self, CHECKS};
use atomos_release_record::exchange::signature;
use atomos_release_record::provenance::{self, Made, Statement};
use atomos_release_record::sums::{Digest, SUMS, Sums};
use atomos_secret::Key;

use super::{bill, debian_version, package_file, sha256};

/// The release's version.
pub(crate) const VERSION: &str = "0.1.0-nightly.20261213";

/// The commit its programs were built from.
pub(crate) const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// Its commit's time, 1 797 156 000 seconds after the epoch.
pub(crate) const BUILT: &str = "2026-12-13T10:00:00Z";

/// The SHA-256 the lock pins the one crate every program links at.
pub(crate) const PINNED: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The stage-3 run the release's build names as the one that tested it.
pub(crate) const RUN: &str = "stage3-20261213T1000Z";

/// A program's bytes: its name, and the commit it says it was built from.
pub(crate) fn program(name: &str) -> Vec<u8> {
    format!("\x7fELF {name} built from {COMMIT}\n").into_bytes()
}

/// Every file of the release's package the bill reads, by its place from
/// the package's root: each program of the release, as its table places
/// it, and the list of the crates it is built from beside the programs --
/// the command line's naming a crate of a registry, which a procedural
/// macro alone brings in, the others none.
pub(crate) fn files() -> Vec<(String, Vec<u8>)> {
    let mut programs = vec![("atomos".to_owned(), "usr/lib/atomos/atomos".to_owned())];
    for program in atomos_programs::beside() {
        programs.push((
            program.name.to_owned(),
            format!("usr/lib/atomos/{}", program.name),
        ));
    }
    for program in atomos_programs::desktop() {
        programs.push((
            program.name.to_owned(),
            format!("usr/lib/atomos/desktop{}", program.path),
        ));
    }
    let mut files = Vec::new();
    for (name, place) in programs {
        let mut list = format!("# The crates {name} is built from\n");
        if name == "atomos" {
            let _ = writeln!(list, "thiserror-impl 2.0.17 {PINNED} excluded");
            let _ = writeln!(list, "libc 0.2.177 {PINNED} required");
        }
        files.push((place, program(&name)));
        files.push((format!("usr/lib/atomos/crates/{name}"), list.into_bytes()));
    }
    files
}

/// `files` in a Debian package: an `ar` archive of `debian-binary`, a
/// control archive and the data's tar, each member's header as `dpkg-deb`
/// writes one, under `./` as dpkg-deb names them.
pub(crate) fn deb(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut data = Writer::new(Vec::new(), Format::Pax);
    data.put(&Header::directory(b"./"), &mut std::io::empty())
        .expect("a directory is written");
    for (place, bytes) in files {
        let name = format!("./{place}");
        let mut contents = bytes.as_slice();
        data.put(
            &Header::file(name.as_bytes(), u64::try_from(bytes.len()).expect("a size")),
            &mut contents,
        )
        .expect("a file is written");
    }
    ar(data.finish().expect("the tar ends"))
}

/// A Debian package whose data is `data`, as it is: an `ar` archive of
/// `debian-binary`, a control archive and `data.tar`, each member's header
/// as `dpkg-deb` writes one.
pub(crate) fn ar(data: Vec<u8>) -> Vec<u8> {
    let mut control = Writer::new(Vec::new(), Format::Pax);
    let said = b"Package: atomos\n";
    control
        .put(
            &Header::file(b"./control", u64::try_from(said.len()).expect("a size")),
            &mut said.as_slice(),
        )
        .expect("the control file is written");
    let control = control.finish().expect("the tar ends");
    let mut deb = b"!<arch>\n".to_vec();
    for (name, contents) in [
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar", control),
        ("data.tar", data),
    ] {
        deb.extend_from_slice(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                0,
                0,
                0,
                "100644",
                contents.len()
            )
            .as_bytes(),
        );
        deb.extend_from_slice(&contents);
        if contents.len() % 2 == 1 {
            deb.push(b'\n');
        }
    }
    deb
}

/// A release key of the test's own, made from a seed of `byte`s: a
/// throwaway, never a key of the project's.
pub(crate) fn key(byte: u8) -> SigningKey {
    SigningKey::from_seed(&Key::new(Box::new([byte; 32]))).expect("a key")
}

/// A checkout of the test's own holding the public half of a release key of
/// the test's own as `docs/release-key.pem`, as the signer's `public` says
/// it; the key beside it, to sign with.
pub(crate) fn keyed() -> (tempfile::TempDir, SigningKey) {
    let checkout = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(checkout.path().join("docs")).expect("made");
    let key = key(0x5a);
    std::fs::write(
        checkout.path().join(crate::release::verify::PUBLIC_KEY),
        key.public().to_pem().expect("its PEM form"),
    )
    .expect("written");
    (checkout, key)
}

/// A release as its build and the signer leave it in `directory`, signed
/// with `key`, in the one layout of `docs/releases.md`: the package, its
/// bill and guide as `describe` writes them, and what [`signed`] writes
/// beside them.
pub(crate) fn published(directory: &Path, key: &SigningKey) {
    let package = directory.join(package_file(VERSION));
    std::fs::write(&package, deb(&files())).expect("written");
    crate::release::describe::describe(
        &crate::release::describe::Asked {
            package,
            version: VERSION.to_owned(),
            commit: COMMIT.to_owned(),
            built: BUILT.to_owned(),
        },
        directory,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    signed(directory, key);
}

/// What the signer's answer leaves beside a release's artefacts in
/// `directory`, its statement naming [`COMMIT`]; see [`signed_at`].
pub(crate) fn signed(directory: &Path, key: &SigningKey) {
    signed_at(directory, key, COMMIT, RUN);
}

/// The release build's statement of [`VERSION`] for `commit`, naming the
/// stage-3 run `run`, about the artefacts `listed`.
pub(crate) fn statement_of(commit: &str, run: &str, listed: &Sums) -> Statement {
    Statement::of(
        &Made {
            commit: commit.to_owned(),
            version: VERSION.to_owned(),
            epoch: 1_797_156_000,
            lock: Digest::of_text(PINNED).expect("a digest"),
            toolchain: vec!["rustc 1.101.0".to_owned(), "cargo 1.101.0".to_owned()],
            environment: "reference".to_owned(),
            surroundings: Vec::new(),
            tested_by: Some(run.to_owned()),
            host: "atomos-build4".to_owned(),
            invocation: "build".to_owned(),
            times: (1_797_160_000, 1_797_163_600),
        },
        listed.entries(),
    )
}

/// What the signer's answer leaves beside a release's artefacts in
/// `directory`, the statement naming `commit` and the run `run`:
/// `SHA256SUMS` over every artefact there -- each file but the list,
/// `CHECKS.txt`, the statements and the signatures -- as `sha256sum`
/// writes it; the build's statement, `CHECKS.txt` and the statement's file
/// as the signer writes them (`checks::published`); and the signature of
/// the list and of `CHECKS.txt` by `key`, each under its namespace
/// (`atomos_release_signer::namespace`).
pub(crate) fn signed_at(directory: &Path, key: &SigningKey, commit: &str, run: &str) {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| {
            name != SUMS
                && name != CHECKS
                && !name.starts_with("provenance.")
                && Path::new(name).extension().and_then(|end| end.to_str()) != Some("sig")
        })
        .collect();
    names.sort();
    let mut listing = String::new();
    for name in &names {
        let bytes = std::fs::read(directory.join(name)).expect("read");
        writeln!(listing, "{}  {name}", sha256(&bytes)).expect("written");
    }
    let sums = Sums::read(listing.as_bytes()).expect("a list in its one form");
    let release = provenance::released(sums.clone(), statement_of(commit, run, &sums), commit)
        .expect("released");
    let files = checks::published(&release, |bytes| {
        Ok::<_, ()>(Digest::of_text(&sha256(bytes)).expect("a digest"))
    })
    .expect("published");
    for (name, bytes) in &files {
        std::fs::write(directory.join(name), bytes).expect("written");
    }
    for (name, bytes) in files.iter().take(2) {
        let signed = key
            .sign(atomos_release_signer::namespace(name), bytes)
            .expect("signed");
        std::fs::write(directory.join(signature(name)), signed.as_bytes()).expect("written");
    }
}

/// Verifies: REQ-RELEASE-113. Technique: partition. Oracle: the names
/// docs/releases.md gives, and Debian's policy on versions (5.6.12: `~`
/// sorts before anything).
#[test]
fn a_release_s_files_are_named_as_its_page_names_them() {
    assert_eq!(
        debian_version("0.1.0-nightly.20261213"),
        "0.1.0~nightly.20261213-1"
    );
    assert_eq!(debian_version("1.0.0"), "1.0.0-1");
    assert_eq!(
        package_file("0.1.0-nightly.20261213"),
        "atomos_0.1.0~nightly.20261213-1_amd64.deb"
    );
    assert_eq!(
        bill("0.1.0-nightly.20261213"),
        "atomos-0.1.0-nightly.20261213.cdx.json"
    );
}
