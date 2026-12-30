// SPDX-License-Identifier: Apache-2.0

//! Go's `go.sum` with `go.mod` read and pinned (decision 0326 point 21),
//! and the `h1:` a module's files are held to: what a lock of every kind of
//! line pins, each refusal as a breaker of its own, every refusal said at
//! once, the files' bounds; real modules' hashes held to the ones Go's
//! checksum database publishes for them; and any lock or zip read or
//! refused without a panic.

use std::io::Cursor;
use std::path::{Path, PathBuf};

use atomos_ecosystem::go::{
    Error, LARGEST, Lock, PROXY, Unhashed, file, hash_of_go_mod, hash_of_zip, list,
};
use atomos_ecosystem::{Integrity, Pinned, Refusal, Refused};
use proptest::prelude::*;

/// Real modules' zips and `go.mod` files as Go's module proxy serves
/// them, the crate's data, which the engine's tests build a project of too.
fn real_modules() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("data/modules")
}

/// The lines Go's checksum database, sum.golang.org, publishes for the
/// fixtures (its `lookup` of each, 2026-12-26).
const PUBLISHED: [(&str, &str); 4] = [
    (
        "xxhash-v1.2.8.zip",
        "h1:31czK/TI9sNkxIKfaUfGlU47BAxQ0ztGgd9vPyqimf8=",
    ),
    (
        "xxhash-v1.2.8.mod",
        "h1:eZbhyaAYD41SGSSsnmcpxVoRiQ/MPUTjUdIIOT9Um7Q=",
    ),
    (
        "errors-v0.9.1.zip",
        "h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=",
    ),
    (
        "errors-v0.9.1.mod",
        "h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=",
    ),
];

/// The 32 bytes `h1` is, as `go.sum` writes it.
fn hash(h1: &str) -> [u8; 32] {
    atomos_cryptography::base64::decode(h1.trim_start_matches("h1:"))
        .expect("base64")
        .try_into()
        .expect("32 bytes")
}

/// An `h1:` of `byte` repeated.
fn h1(byte: u8) -> String {
    format!("h1:{}", atomos_cryptography::base64::encode(&[byte; 32]))
}

/// A pin of a zip, `go_mod` false, or of a `go.mod`.
fn pinned_module(path: &str, version: &str, go_mod: bool, byte: u8) -> Pinned {
    let (integrity, suffix, written) = if go_mod {
        (Integrity::GoMod([byte; 32]), "mod", "/go.mod")
    } else {
        (Integrity::GoZip([byte; 32]), "zip", "")
    };
    Pinned {
        entry: format!("{path} {version}{written}"),
        name: path.to_owned(),
        version: version.to_owned(),
        url: format!("{PROXY}/{}", file(path, version, suffix)),
        integrity,
        install_script: false,
    }
}

/// Verifies: REQ-ECOSYSTEM-12. Technique: partition -- one line of each
/// kind `go.sum` holds: a module's zip and its `go.mod`, a path with
/// capitals, a pseudo-version, the same line twice, empty lines and the
/// empty `go.mod`'s line `go` passes over; and each directive of `go.mod`
/// that bears on them: a requirement alone and in a block, a replacement by
/// a module of one version and of every version, by a directory inside the
/// tree, and every other directive passed over. Oracle: reference -- the
/// Go Modules Reference on `go.sum` and `go.mod`, and golang.org/x/mod's
/// `module.EscapePath`.
#[test]
fn every_line_of_go_sum_is_pinned_at_the_proxy_and_a_directory_in_the_tree_is_the_project_s() {
    let go_sum = format!(
        "github.com/BurntSushi/toml v1.3.2 {a}\n\
         github.com/BurntSushi/toml v1.3.2/go.mod {b}\n\
         \n\
         golang.org/x/text v0.0.0-20170915032832-14c0d48ead0c/go.mod {c}\n\
         golang.org/x/text v0.0.0-20170915032832-14c0d48ead0c/go.mod {c}\n\
         example.com/fork v1.0.0/go.mod {d}\n\
         example.com/gone v1.0.0/go.mod h1:G7mAYYxgmS0lVkHyy2hEOLQCFB0DlQFTMLWggykrydY=\n",
        a = h1(1),
        b = h1(2),
        c = h1(3),
        d = h1(4),
    );
    let go_mod = "// The project.\nmodule example.com/project\n\ngo 1.24\ntoolchain go1.24.4\n\n\
                  require github.com/BurntSushi/toml v1.3.2\n\
                  require (\n\
                  \tgolang.org/x/text v0.0.0-20170915032832-14c0d48ead0c // indirect\n\
                  \texample.com/old v0.9.0\n\
                  \texample.com/local v1.0.0\n\
                  )\n\
                  replace example.com/old v0.9.0 => example.com/fork v1.0.0\n\
                  replace example.com/old => ./never\n\
                  replace (\n\texample.com/local => ./vendor/local\n)\n\
                  exclude example.com/bad v1.0.0\nretract v0.1.0\ngodebug default=go1.21\n";
    let pins = Lock::read(go_sum.as_bytes(), go_mod.as_bytes())
        .expect("read")
        .pins()
        .expect("pinned");
    assert_eq!(
        pins.downloads,
        [
            pinned_module("github.com/BurntSushi/toml", "v1.3.2", false, 1),
            pinned_module("github.com/BurntSushi/toml", "v1.3.2", true, 2),
            pinned_module(
                "golang.org/x/text",
                "v0.0.0-20170915032832-14c0d48ead0c",
                true,
                3
            ),
            pinned_module("example.com/fork", "v1.0.0", true, 4),
        ]
    );
    assert_eq!(
        pins.downloads[0].url,
        "https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/v1.3.2.zip"
    );
    assert_eq!(
        pins.own,
        [
            "example.com/old => ./never",
            "example.com/local => ./vendor/local"
        ]
    );
    assert_eq!(
        list("github.com/BurntSushi/toml"),
        "github.com/!burnt!sushi/toml/@v/list"
    );
}

/// Verifies: REQ-ECOSYSTEM-12. Technique: partition, fault-injection -- one
/// entry of each kind decision 0326 point 21 refuses, in one lock: a
/// replacement by a directory outside the tree, rooted and above it; a
/// requirement, and a replacing module, whose `go.mod` no line pins; a hash
/// of another algorithm, one not written as `h1:`, one of a wrong length;
/// a path and a version Go does not fetch; and one file pinned by two
/// hashes. Oracle: specification -- decision 0326 point 21: the lock is
/// refused whole, every refusal named.
#[test]
fn every_entry_point_21_refuses_is_named_with_why_and_the_lock_is_refused_whole() {
    let go_sum = format!(
        "example.com/a v1.0.0/go.mod {one}\n\
         example.com/b v1.0.0 h2:AAAA\n\
         example.com/c v1.0.0 sha256-AAAA\n\
         example.com/d v1.0.0 h1:AAAA\n\
         Example.com/e v1.0.0 {one}\n\
         example.com/f 1.0.0 {one}\n\
         example.com/g v1.0.0 {one}\n\
         example.com/g v1.0.0 {two}\n",
        one = h1(1),
        two = h1(2),
    );
    let go_mod = "module example.com/project\n\
                  require (\n\texample.com/a v1.0.0\n\texample.com/missing v2.0.0\n\
                  \texample.com/swapped v1.0.0\n\texample.com/up v1.0.0\n\texample.com/root v1.0.0\n)\n\
                  replace example.com/swapped => example.com/nowhere v3.0.0\n\
                  replace example.com/up => ../up\n\
                  replace example.com/root v1.0.0 => /srv/root\n";
    let refused = Lock::read(go_sum.as_bytes(), go_mod.as_bytes())
        .expect("read")
        .pins()
        .expect_err("refused");
    let entry = |entry: &str, refusal| Refused {
        entry: entry.to_owned(),
        refusal,
    };
    assert_eq!(
        refused.refused(),
        [
            entry("example.com/b v1.0.0", Refusal::NotH1("h2".to_owned())),
            entry(
                "example.com/c v1.0.0",
                Refusal::MalformedHash("sha256-AAAA".to_owned())
            ),
            entry(
                "example.com/d v1.0.0",
                Refusal::MalformedHash("h1:AAAA".to_owned())
            ),
            entry(
                "Example.com/e v1.0.0",
                Refusal::Misnamed("Example.com/e v1.0.0".to_owned())
            ),
            entry(
                "example.com/f 1.0.0",
                Refusal::Misnamed("example.com/f 1.0.0".to_owned())
            ),
            entry("example.com/g v1.0.0", Refusal::Contradictory(h1(1), h1(2))),
            entry("example.com/up => ../up", Refusal::Path("../up".to_owned())),
            entry(
                "example.com/root => /srv/root",
                Refusal::Path("/srv/root".to_owned())
            ),
            entry("example.com/missing v2.0.0/go.mod", Refusal::Unsummed),
            entry("example.com/nowhere v3.0.0/go.mod", Refusal::Unsummed),
        ]
    );
    let said = refused.to_string();
    assert!(said.starts_with("10 entries of the lock are not pinned\n"));
    assert!(said.contains(
        "it is pinned by h2, not by h1:, the one hash go writes and holds a module to: \
         `go mod tidy` writes go.sum's lines anew"
    ));
    assert!(said.contains(
        "go.sum pins no go.mod of it, which go would fetch unpinned: `go mod tidy` writes the \
         lines go.sum lacks"
    ));
}

/// Verifies: REQ-ECOSYSTEM-12. Technique: boundary, fault-injection --
/// each file at its bound and past it, not UTF-8, and each line `go` would
/// not read. Oracle: specification -- CONTRIBUTING §7 (every parser
/// boundary bounded) and the Go Modules Reference's grammar of `go.mod`.
#[test]
fn a_lock_is_read_within_its_bounds_as_go_writes_it() {
    let mut padded = vec![b'\n'; LARGEST];
    assert!(Lock::read(&padded, &padded).is_ok());
    padded.push(b'\n');
    for (go_sum, go_mod, file) in [
        (&padded[..], &b""[..], "go.sum"),
        (&b""[..], &padded[..], "go.mod"),
    ] {
        assert!(matches!(
            Lock::read(go_sum, go_mod),
            Err(Error::TooLarge { file: said, length }) if said == file && length == LARGEST + 1
        ));
    }
    assert!(matches!(
        Lock::read(b"\xff", b""),
        Err(Error::NotText { file: "go.sum", .. })
    ));
    assert!(matches!(
        Lock::read(b"", b"\xff"),
        Err(Error::NotText { file: "go.mod", .. })
    ));
    for (go_sum, go_mod, file, line, form) in [
        (
            "a v1.0.0\n",
            "",
            "go.sum",
            1,
            "a line of other than three fields",
        ),
        (
            "",
            "module a\nrequire a\n",
            "go.mod",
            2,
            "a requirement other than a path and a version",
        ),
        (
            "",
            "replace a => b\n",
            "go.mod",
            1,
            "a replacement other than `old [version] => new [version]`",
        ),
        (
            "",
            "replace a v1 v2 => b v1\n",
            "go.mod",
            1,
            "a replacement other than `old [version] => new [version]`",
        ),
        (
            "",
            "replace a\n",
            "go.mod",
            1,
            "a replacement other than `old [version] => new [version]`",
        ),
        (
            "",
            "replace a => ./b v1\n",
            "go.mod",
            1,
            "a replacement other than `old [version] => new [version]`",
        ),
        (
            "",
            "module \"a\n",
            "go.mod",
            1,
            "a string that is not closed",
        ),
        (
            "",
            "\nrequire (\n",
            "go.mod",
            2,
            "a block that is not closed",
        ),
    ] {
        let error = Lock::read(go_sum.as_bytes(), go_mod.as_bytes()).expect_err("refused");
        assert!(
            matches!(&error, Error::Line { file: said, line: at, form: what, .. }
                if *said == file && *at == line && *what == form),
            "{go_sum:?} {go_mod:?}: {}",
            atomos_error::said(&error)
        );
    }
}

/// Verifies: REQ-ECOSYSTEM-13. Technique: differential -- two real
/// modules, one of a path with capitals, each its zip and its `go.mod`;
/// and each with one byte changed. Oracle: reference -- the `h1:` lines Go's
/// checksum database publishes for these very files.
#[test]
fn a_real_module_s_files_hash_to_the_h1_go_s_checksum_database_publishes() {
    for (name, published) in PUBLISHED {
        let mut bytes = std::fs::read(real_modules().join(name)).expect("the fixture");
        let pin = if std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "zip")
        {
            assert_eq!(
                hash_of_zip(&bytes).expect("hashed"),
                hash(published),
                "{name}"
            );
            Integrity::GoZip(hash(published))
        } else {
            assert_eq!(hash_of_go_mod(&bytes), hash(published), "{name}");
            Integrity::GoMod(hash(published))
        };
        assert!(pin.holds(&bytes), "{name}");
        assert_eq!(pin.to_string(), published);
        assert_eq!(pin.algorithm(), "h1");
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(!pin.holds(&bytes), "{name}, changed");
    }
}

/// A zip of `files`, each a name and its contents, deflated.
fn zipped(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = atomos_archive::zip::Writer::new(Cursor::new(Vec::new())).expect("a writer");
    for (name, contents) in files {
        writer
            .put(
                &atomos_archive::zip::Header::file(name),
                &mut &contents[..],
                contents.len() as u64,
            )
            .expect("written");
    }
    writer.finish().expect("finished").into_inner()
}

/// `bytes` with every `from` replaced by `to`, of its length: a name
/// changed where the local header and the directory write it.
fn renamed(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let mut at = 0;
    while let Some(found) = out[at..]
        .windows(from.len())
        .position(|window| window == from)
    {
        out[at + found..at + found + from.len()].copy_from_slice(to);
        at += found + from.len();
    }
    out
}

/// Verifies: REQ-ECOSYSTEM-13. Technique: partition, fault-injection -- the
/// order of names, a file of no bytes, and each zip `h1:` is no hash of: not
/// a zip, a name written twice, a name with a line break, a file of another
/// method, a file not its CRC-32. Oracle: specification -- golang.org/x/mod's `dirhash.Hash1`:
/// a line per file in the order of their names, which no line break may
/// split; and its module zip format, which refuses a name twice.
#[test]
fn a_zip_s_h1_is_over_every_file_by_name_and_a_zip_go_would_not_read_has_none() {
    let lines = format!(
        "{}  m@v1/a\n{}  m@v1/b\n",
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"")),
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"bee")),
    );
    let expected = atomos_cryptography::digest::standard(
        atomos_cryptography::digest::Standard::GoModuleHash,
        lines.as_bytes(),
    );
    assert_eq!(
        hash_of_zip(&zipped(&[("m@v1/b", b"bee"), ("m@v1/a", b"")])).expect("hashed"),
        expected
    );
    assert!(matches!(
        hash_of_zip(b"not a zip"),
        Err(Unhashed::Unread(_))
    ));
    let twice = renamed(
        &zipped(&[("m@v1/a", b"1"), ("m@v1/b", b"2")]),
        b"m@v1/b",
        b"m@v1/a",
    );
    assert!(matches!(
        hash_of_zip(&twice),
        Err(Unhashed::Unread(atomos_archive_read::zip::Error::Repeated(name))) if name == "m@v1/a"
    ));
    let broken = renamed(&zipped(&[("m@v1/a", b"1")]), b"m@v1/a", b"m@v1\na");
    assert!(matches!(
        hash_of_zip(&broken),
        Err(Unhashed::LineBreak(name)) if name == "m@v1\na"
    ));
    // Method 8, deflate, written as 12, bzip2: at offset 8 of the local
    // header and 10 of the directory's record.
    let mut other = zipped(&[("m@v1/a", b"1")]);
    other[8] = 12;
    let directory = other
        .windows(4)
        .position(|window| window == [0x50, 0x4b, 0x01, 0x02])
        .expect("a directory record");
    other[directory + 10] = 12;
    assert!(matches!(hash_of_zip(&other), Err(Unhashed::Unread(_))));
    // A file whose bytes are not those its CRC-32 says, at offset 14 of
    // the local header and 16 of the directory's record: refused as it is
    // read.
    let mut changed = zipped(&[("m@v1/a", b"1")]);
    changed[14] ^= 0xff;
    let directory = changed
        .windows(4)
        .position(|window| window == [0x50, 0x4b, 0x01, 0x02])
        .expect("a directory record");
    changed[directory + 16] ^= 0xff;
    assert!(matches!(
        hash_of_zip(&changed),
        Err(Unhashed::Unread(atomos_archive_read::zip::Error::Read(_)))
    ));
    assert!(!Integrity::GoZip(expected).holds(b"not a zip"));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ECOSYSTEM-12. Technique: property -- any text as
    /// `go.sum` and `go.mod`. Oracle: invariant -- read or refused, never a
    /// panic; whatever is pinned is fetched from the proxy by its `h1:`.
    #[test]
    fn any_lock_is_pinned_or_refused_without_a_panic(
        go_sum in "[a-zA-Z0-9./: =\n-]{0,200}",
        go_mod in "[a-zA-Z0-9./ =>()\"`\n-]{0,200}",
    ) {
        if let Ok(lock) = Lock::read(go_sum.as_bytes(), go_mod.as_bytes())
            && let Ok(pins) = lock.pins()
        {
            let below = format!("{PROXY}/");
            for pinned in pins.downloads {
                prop_assert!(pinned.url.starts_with(&below));
                prop_assert!(matches!(pinned.integrity, Integrity::GoZip(_) | Integrity::GoMod(_)));
            }
        }
    }

    /// Verifies: REQ-ECOSYSTEM-13. Technique: property -- any bytes as a
    /// module's zip. Oracle: invariant -- a hash or a refusal, never a
    /// panic.
    #[test]
    fn any_zip_is_hashed_or_refused_without_a_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = hash_of_zip(&bytes);
    }
}
