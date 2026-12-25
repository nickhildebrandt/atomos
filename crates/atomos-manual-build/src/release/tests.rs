// SPDX-License-Identifier: Apache-2.0

//! The release module's tests, and a release made for them: a Debian
//! package laid out as `ci/release-package.sh` makes one -- `debian-binary`, `control.tar` and
//! `data.tar` in an `ar` archive (deb(5)) -- holding every program of the
//! release where the package installs it, each with the list of the crates
//! it is built from in `crates/`, as `release_crates` writes it; the
//! workspace's own release key, whose halves `docs/releases.md` publishes;
//! and a checkout of a release key of the test's own, to sign with.

use std::fmt::Write as _;
use std::path::Path;

use atomos_archive::tar::{Format, Header, Writer};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_release_record::checks::{self, CHECKS, SUMS, statement_name};
use atomos_release_record::statement::{Made, Statement};
use atomos_release_record::sums::{Digest, Sums};

use super::{bill, debian_version, package_file, sha256};

/// The release's version.
pub(crate) const VERSION: &str = "0.1.0-nightly.20261213";

/// The commit its programs were built from.
pub(crate) const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// Its commit's time, 1 797 156 000 seconds after the epoch.
pub(crate) const BUILT: &str = "2026-12-13T10:00:00Z";

/// The SHA-256 the lock pins the one crate every program links at.
pub(crate) const PINNED: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// A workspace of the test's own holding the repository's release key:
/// its public halves and the page that publishes their fingerprints, each
/// read from where the repository has it.
pub(crate) fn workspace() -> tempfile::TempDir {
    let checkout = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(checkout.path().join("docs")).expect("made");
    for (file, repository) in crate::site::release::tests::PUBLISHED {
        std::fs::copy(repository, checkout.path().join(file)).expect("copied");
    }
    checkout
}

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

/// A checkout of the test's own, for a release key of the test's own: the
/// Ed25519 half made for the test, the ML-DSA-87 half the project's public
/// one, both in its `docs/` and their fingerprints published in its
/// `docs/releases.md` as the project's page publishes them. The Ed25519
/// half's private key beside it, to sign with.
pub(crate) fn keyed() -> (tempfile::TempDir, PrivateKey) {
    let checkout = tempfile::tempdir().expect("a directory");
    let docs = checkout.path().join("docs");
    std::fs::create_dir(&docs).expect("made");
    let key = PrivateKey::generate(Kind::Ed25519).expect("a key");
    let public = key.public().expect("its public half");
    let fingerprint = sha256(&public.der().expect("its DER form"));
    std::fs::write(
        docs.join("release-key-ed25519.pem"),
        public.pem().expect("its PEM form"),
    )
    .expect("written");
    let project = crate::site::release::halves(workspace().path()).expect("the project's key");
    let ml_dsa = project
        .iter()
        .find(|half| half.name == "ML-DSA-87")
        .expect("the ML-DSA-87 half");
    std::fs::write(docs.join(ml_dsa.file), &ml_dsa.pem).expect("written");
    std::fs::write(
        docs.join("releases.md"),
        format!(
            "| Half | Fingerprint |\n| --- | --- |\n| Ed25519 | `{fingerprint}` |\n\
             | ML-DSA-87 | `{}` |\n",
            ml_dsa.fingerprint
        ),
    )
    .expect("written");
    (checkout, key)
}

/// A release as its build and its signer leave it in `directory`, for
/// the release key of the checkout `checkout`, in the one layout of
/// `docs/releases.md`: the package, its bill and guide as `describe`
/// writes them, and what [`signed`] writes beside them.
pub(crate) fn published(directory: &Path, checkout: &Path, key: &PrivateKey) {
    let package = directory.join(package_file(VERSION));
    std::fs::write(&package, deb(&files())).expect("written");
    crate::release::describe::describe(
        checkout,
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

/// What the signer leaves beside a release's artefacts in `directory`, as
/// `atomos-ci`'s `release::sign` writes it, the release VM's and the
/// rebuild's statements naming [`COMMIT`]; see [`signed_at`].
pub(crate) fn signed(directory: &Path, key: &PrivateKey) {
    signed_at(directory, key, COMMIT);
}

/// What the signer leaves beside a release's artefacts in `directory`, the
/// statements naming `commit`: `SHA256SUMS` over every artefact there --
/// each file but the list, `CHECKS.txt`, the statements and the
/// signatures -- as `sha256sum` writes it; the release VM's statement,
/// which names the stage-3 run that tested it, and the rebuild's, each as
/// `provenance.<host>.json`; `CHECKS.txt` of them; and each half's
/// signature of the list and of `CHECKS.txt` -- the Ed25519 half's by
/// `key`, the ML-DSA-87 half's a file of bytes the test does not sign.
pub(crate) fn signed_at(directory: &Path, key: &PrivateKey, commit: &str) {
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
    std::fs::write(directory.join(SUMS), &listing).expect("written");
    let sums = Sums::read(listing.as_bytes()).expect("a list in its one form");
    let statement = |host: &str, tested_by: Option<&str>| {
        Statement::of(
            &Made {
                commit: commit.to_owned(),
                version: VERSION.to_owned(),
                epoch: 1_797_156_000,
                lock: Digest::of_text(PINNED).expect("a digest"),
                toolchain: vec!["rustc 1.101.0".to_owned(), "cargo 1.101.0".to_owned()],
                environment: if tested_by.is_some() {
                    "reference"
                } else {
                    "changed"
                }
                .to_owned(),
                surroundings: Vec::new(),
                tested_by: tested_by.map(str::to_owned),
                host: host.to_owned(),
                invocation: "build".to_owned(),
                times: (1_797_160_000, 1_797_163_600),
            },
            sums.entries(),
        )
    };
    let tested = statement("atomos-build4", Some("stage3-20261213T1000Z"));
    let rebuilt = statement("router", None);
    let (tested_bytes, rebuilt_bytes) = (tested.written(), rebuilt.written());
    std::fs::write(directory.join(statement_name(&tested)), &tested_bytes).expect("written");
    std::fs::write(directory.join(statement_name(&rebuilt)), &rebuilt_bytes).expect("written");
    let checks = checks::written(
        &sums,
        (&tested, sha256(tested_bytes.as_bytes()).as_str()),
        (&rebuilt, sha256(rebuilt_bytes.as_bytes()).as_str()),
    );
    std::fs::write(directory.join(CHECKS), &checks).expect("written");
    for (signed, bytes) in [(SUMS, listing.as_bytes()), (CHECKS, checks.as_bytes())] {
        std::fs::write(
            directory.join(format!("{signed}.ed25519.sig")),
            key.sign(bytes).expect("signed"),
        )
        .expect("written");
        std::fs::write(directory.join(format!("{signed}.mldsa87.sig")), "unsigned")
            .expect("written");
    }
}

/// Requirement: the release's files are named as `docs/releases.md`
/// names them and `ci/release-package.sh` makes the package. Technique:
/// one nightly and one release. Oracle: the names written by hand from
/// `docs/releases.md` and Debian's policy on versions (5.6.12: `~` sorts
/// before anything).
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
