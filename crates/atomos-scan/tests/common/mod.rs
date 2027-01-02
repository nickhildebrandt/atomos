// SPDX-License-Identifier: Apache-2.0

//! The feeds of the fixtures, published as their publishers publish them,
//! and a keeper that fetches them from there.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_cache::usage::Usage;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_scan::confined::Reader;
use atomos_scan::feeds::Addresses;
use atomos_scan::fetch::Keeper;
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::published::{Document, Published};

/// The tests `trials` lists, run by the harness -- where this program is not
/// started as the feeds' reader: a test's keeper starts this program as its
/// reader ([`reader`]), which a libtest harness, starting its threads
/// first, could not be.
pub(crate) fn main(trials: impl FnOnce() -> Vec<Trial>) -> std::process::ExitCode {
    atomos_scan::confined::entered();
    atomos_test_harness::main(Threads::Asked, |_| trials())
}

/// The test `test`, named `name`: it passes where it returns, and fails
/// where it panics.
pub(crate) fn trial(name: &str, test: fn()) -> Trial {
    Trial::test(name, move || {
        test();
        Ok(())
    })
}

/// The feeds' reader of the tests: this program, which is the reader where
/// it is started as one ([`main`]).
pub(crate) fn reader() -> Reader {
    Reader::at(std::env::current_exe().expect("this test's program"))
}

/// Where the fixtures of the feeds are.
pub(crate) fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("data/feeds")
}

/// The fixture `name`.
pub(crate) fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixtures().join(name)).expect("a fixture")
}

/// `bytes`, gzip-compressed.
pub(crate) fn gzipped(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new()).expect("an encoder");
    encoder.write_all(bytes).expect("written");
    encoder.finish().expect("finished")
}

/// The SHA-256 of `bytes`, in lowercase hexadecimal.
pub(crate) fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// A document of `body`, tagged `tag`.
pub(crate) fn tagged(body: Vec<u8>, tag: &str) -> Document {
    Document {
        body,
        entity_tag: Some(format!("\"{tag}\"")),
        ..Document::default()
    }
}

/// Every feed of the fixtures, published as its publisher publishes it
/// ([`Published::feeds`]), OSV's archive of Go's modules among them.
pub(crate) fn published() -> Published {
    Published::feeds(&fixtures())
}

/// Where OSV's archive of Go's modules is published: the path the scan
/// asks for under `Addresses::osv`, `/Go/all.zip`.
pub(crate) const GO: &str = "/osv/Go/all.zip";

/// Where `published` publishes each feed.
pub(crate) fn addresses(published: &Published) -> Addresses {
    Addresses {
        tracker: published.url("/tracker/data/json"),
        osv: published.url("/osv"),
        nvd: published.url("/nvd"),
        kev: published.url("/kev.json"),
        epss: published.url("/epss/current.csv.gz"),
        chromiumdash: published.url(atomos_testkit::published::CHROMIUMDASH),
    }
}

/// Nothing judged by revocation: every publisher of these tests is the
/// test's own.
pub(crate) fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// The scan's client, trusting `published` alone and reaching its host.
pub(crate) fn client(published: &Published) -> atomos_https::Client {
    atomos_https::Client::trusting_only(
        atomos_http_agent::policy::SCAN,
        published.pem(),
        atomos_cryptography::tls::revocation::Authority::Project,
        unchecked(),
    )
    .expect("a client")
    .reaching(&published.url("/"))
}

/// A keeper in `directory`, fetching from `published` and trusting it alone.
pub(crate) fn keeper(directory: &Path, published: &Published) -> Keeper {
    Keeper::open(
        directory,
        &usage(),
        client(published),
        addresses(published),
        reader(),
    )
    .expect("a keeper")
}

/// What a test's keeper notes the feeds it takes and keeps in.
pub(crate) fn usage() -> Usage {
    Usage::new()
}

/// Every source package the fixtures' image `gw` holds: what is read of the
/// tracker's export and OSV's archive.
pub(crate) fn packages() -> BTreeSet<String> {
    [
        "openssh",
        "openssl",
        "linux",
        "linux-signed-amd64",
        "zlib",
        "dbus",
        "containerd",
        "golang-1.24",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Every module of Go's of the planted records of the fixtures' archive of
/// Go (`osv-go/`) -- containerd 2's and Go's standard library -- as a
/// scan of an image holding k3s wants them: what is read of OSV's archive
/// of `Go`.
pub(crate) fn modules() -> BTreeSet<String> {
    ["github.com/containerd/containerd/v2", "stdlib"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Every crate the fixtures' image `gw` holds: what is read of OSV's
/// archive of `crates.io`.
pub(crate) fn crates() -> BTreeSet<String> {
    ["cggmp21", "lzw", "smallvec"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// The feeds `keeper` takes as `taking` says, for the fixtures' packages,
/// crates and Go modules.
pub(crate) fn fed(
    keeper: &Keeper,
    taking: &atomos_scan::fetch::Taking,
) -> Result<atomos_scan::fetch::Feeds, atomos_scan::fetch::Error> {
    keeper.feeds("Debian:13", &packages(), &crates(), &modules(), taking)
}
