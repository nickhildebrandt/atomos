// SPDX-License-Identifier: Apache-2.0

//! A repository's objects, read where Git keeps them, and every way what is
//! kept there can be broken: refused, naming the object, never read as
//! another.

mod common;

use std::os::unix::fs::PermissionsExt as _;

use atomos_revision::object::{Kind, id};
use atomos_revision::store::{Error, Store};

use common::{Repository, Stored};

/// A directory of objects of its own.
fn objects() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("objects-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory")
}

#[test]
fn a_loose_object_and_a_packed_one_are_read_as_their_kind_and_bytes() {
    let at = objects();
    let blob = Repository::loose_in(at.path(), Kind::Blob, b"loose\n");
    let names = common::pack(
        at.path(),
        "pack-a",
        &[Stored::Whole(Kind::Tree, b"".to_vec())],
    );
    let store = Store::open(at.path()).expect("opened");
    assert_eq!(
        store.read(&blob).expect("read"),
        (Kind::Blob, b"loose\n".to_vec())
    );
    assert_eq!(
        store.read(&names[0]).expect("read"),
        (Kind::Tree, Vec::new())
    );
}

#[test]
fn an_object_kept_under_another_s_name_is_refused() {
    let at = objects();
    let blob = Repository::loose_in(at.path(), Kind::Blob, b"one\n");
    let other = id(Kind::Blob, b"two\n");
    let (from, to) = (hex::encode(blob), hex::encode(other));
    std::fs::create_dir_all(at.path().join(&to[..2])).expect("its directory");
    std::fs::rename(
        at.path().join(&from[..2]).join(&from[2..]),
        at.path().join(&to[..2]).join(&to[2..]),
    )
    .expect("moved");
    let store = Store::open(at.path()).expect("opened");
    let refused = store.read(&other).expect_err("another object");
    assert!(
        matches!(refused, Error::Mismatch(ref name) if *name == to),
        "{refused}"
    );
    assert!(matches!(store.read(&blob), Err(Error::Absent(_))));
}

#[test]
fn a_loose_object_whose_envelope_is_broken_is_refused() {
    let at = objects();
    let name = id(Kind::Blob, b"x");
    let hexadecimal = hex::encode(name);
    std::fs::create_dir_all(at.path().join(&hexadecimal[..2])).expect("its directory");
    std::fs::write(
        at.path().join(&hexadecimal[..2]).join(&hexadecimal[2..]),
        common::deflated(b"blob 9\0x"),
    )
    .expect("written");
    let store = Store::open(at.path()).expect("opened");
    assert!(matches!(store.read(&name), Err(Error::Loose(..))));
}

#[test]
fn a_file_of_the_store_that_cannot_be_read_says_which() {
    let at = objects();
    let name = Repository::loose_in(at.path(), Kind::Blob, b"shut\n");
    let hexadecimal = hex::encode(name);
    let file = at.path().join(&hexadecimal[..2]).join(&hexadecimal[2..]);
    std::fs::write(&file, b"no zlib").expect("written");
    let store = Store::open(at.path()).expect("opened");
    let refused = store.read(&name).expect_err("not deflated");
    assert!(
        matches!(refused, Error::Unreadable(ref path, _) if *path == file),
        "{refused}"
    );
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).expect("shut");
    assert!(matches!(store.read(&name), Err(Error::Unreadable(..))));
    std::fs::write(at.path().join("info"), b"a file where a directory is").expect("written");
    assert!(matches!(Store::open(at.path()), Err(Error::Unreadable(..))));
    let packs = objects();
    std::fs::write(packs.path().join("pack"), b"a file where a directory is").expect("written");
    assert!(matches!(
        Store::open(packs.path()),
        Err(Error::Unreadable(..))
    ));
    let indexes = objects();
    std::fs::create_dir_all(indexes.path().join("pack/pack-x.idx")).expect("a directory");
    assert!(matches!(
        Store::open(indexes.path()),
        Err(Error::Unreadable(..))
    ));
}

#[test]
fn a_packed_object_its_pack_does_not_hold_as_described_is_refused() {
    // A header whose length is not what is deflated after it.
    let at = objects();
    let name = id(Kind::Blob, b"abc");
    let mut bytes = vec![0x34];
    bytes.extend_from_slice(&common::deflated(b"abc"));
    common::pack(at.path(), "pack-a", &[Stored::Raw { name, bytes }]);
    let store = Store::open(at.path()).expect("opened");
    assert!(matches!(store.read(&name), Err(Error::Broken(_))));

    // A header of a kind Git has not.
    let at = objects();
    common::pack(
        at.path(),
        "pack-a",
        &[Stored::Raw {
            name,
            bytes: vec![0x53],
        }],
    );
    let store = Store::open(at.path()).expect("opened");
    assert!(matches!(store.read(&name), Err(Error::Pack(..))));

    // A delta whose base is itself: no way back.
    let at = objects();
    common::pack(
        at.path(),
        "pack-a",
        &[Stored::Raw {
            name,
            bytes: [vec![0x60, 0x00], common::deflated(b"")].concat(),
        }],
    );
    let store = Store::open(at.path()).expect("opened");
    assert!(matches!(store.read(&name), Err(Error::Broken(_))));

    // A delta whose base is the object it makes, by name: a loop, bounded.
    let at = objects();
    let mut looped = vec![0x70];
    looped.extend_from_slice(&name);
    looped.extend_from_slice(&common::deflated(b""));
    common::pack(
        at.path(),
        "pack-a",
        &[Stored::Raw {
            name,
            bytes: looped,
        }],
    );
    let store = Store::open(at.path()).expect("opened");
    assert!(matches!(store.read(&name), Err(Error::Broken(_))));

    // A length past what any object read here is.
    let at = objects();
    common::pack(
        at.path(),
        "pack-a",
        &[Stored::Raw {
            name,
            bytes: vec![0xbf, 0xff, 0xff, 0xff, 0x7f],
        }],
    );
    let store = Store::open(at.path()).expect("opened");
    assert!(matches!(store.read(&name), Err(Error::Large(_))));
}

#[test]
fn an_object_and_what_it_is_made_from_share_one_budget() {
    // A base that fits, and a delta of it that says it is longer than what
    // is left: refused before either is made.
    let at = objects();
    let base = vec![b'a'; 1 << 20];
    let mut said = Vec::new();
    for mut length in [base.len(), atomos_revision::store::BUDGET] {
        loop {
            let byte = u8::try_from(length & 0x7f).expect("seven bits");
            length >>= 7;
            if length == 0 {
                said.push(byte);
                break;
            }
            said.push(byte | 0x80);
        }
    }
    let names = common::pack(
        at.path(),
        "pack-a",
        &[
            Stored::Whole(Kind::Blob, base),
            Stored::Offset {
                base: 1,
                delta: said,
                made: (Kind::Blob, b"never made".to_vec()),
            },
        ],
    );
    let store = Store::open(at.path()).expect("opened");
    assert!(matches!(store.read(&names[1]), Err(Error::Delta(..))));
    // A loose object that inflates past it.
    let at = objects();
    let large = vec![0u8; atomos_revision::store::BUDGET + 1];
    let name = Repository::loose_in(at.path(), Kind::Blob, &large);
    let store = Store::open(at.path()).expect("opened");
    let refused = store.read(&name).expect_err("too large");
    assert!(matches!(refused, Error::Large(_)), "{refused}");
    // A delta by name whose loose base fits alone -- its envelope, `blob`
    // and its length, fourteen bytes more -- and not beside the delta's
    // twenty: past what the delta left of it.
    let at = objects();
    let base = vec![0u8; atomos_revision::store::BUDGET - 16];
    let name = Repository::loose_in(at.path(), Kind::Blob, &base);
    let delta = common::deflated(&[0x41; 20]);
    // A delta by name of twenty bytes, inflated: kind 7, four, and 16 more.
    let mut bytes = vec![0xf4, 0x01];
    bytes.extend_from_slice(&name);
    bytes.extend_from_slice(&delta);
    let made = id(Kind::Blob, b"x");
    common::pack(at.path(), "pack-b", &[Stored::Raw { name: made, bytes }]);
    let store = Store::open(at.path()).expect("opened");
    let refused = store.read(&made).expect_err("too large");
    assert!(matches!(refused, Error::Large(_)), "{refused}");
}

#[test]
fn alternates_are_followed_as_git_follows_them() {
    let own = objects();
    let first = objects();
    let second = objects();
    let blob = Repository::loose_in(second.path(), Kind::Blob, b"two away\n");
    // A quoted path, a comment, a line with nothing; and the next one's
    // alternates, relative to it, back to the first again: no loop.
    let quoted = format!(
        "# shared\n\n\"{}\"\n",
        first.path().display().to_string().replace('-', "\\055")
    );
    std::fs::create_dir_all(own.path().join("info")).expect("info");
    std::fs::write(own.path().join("info/alternates"), quoted).expect("written");
    std::fs::create_dir_all(first.path().join("info")).expect("info");
    std::fs::write(
        first.path().join("info/alternates"),
        format!("{}\n{}\n", second.path().display(), first.path().display()),
    )
    .expect("written");
    std::fs::create_dir_all(second.path().join("info")).expect("info");
    std::fs::write(
        second.path().join("info/alternates"),
        format!("{}\n", own.path().display()),
    )
    .expect("written");
    let store = Store::open(own.path()).expect("opened");
    assert_eq!(
        store.read(&blob).expect("read"),
        (Kind::Blob, b"two away\n".to_vec())
    );
    // A quote that does not end is a path as it is written; one that ends
    // in an escape Git has not, too.
    for line in ["\"unended\n", "\"bad\\q\"\n", "\"cut\\0\"\n"] {
        let alone = objects();
        std::fs::create_dir_all(alone.path().join("info")).expect("info");
        std::fs::write(alone.path().join("info/alternates"), line).expect("written");
        assert!(Store::open(alone.path()).is_ok(), "{line}");
    }
}

#[test]
fn alternates_nested_deeper_than_git_follows_are_not_read() {
    // Seven directories, each the next one's alternate: the object in the
    // seventh is six away, past Git's five.
    let chain: Vec<tempfile::TempDir> = (0..8).map(|_| objects()).collect();
    for pair in chain.windows(2) {
        std::fs::create_dir_all(pair[0].path().join("info")).expect("info");
        std::fs::write(
            pair[0].path().join("info/alternates"),
            format!("{}\n", pair[1].path().display()),
        )
        .expect("written");
    }
    let near = Repository::loose_in(chain[6].path(), Kind::Blob, b"six away\n");
    let far = Repository::loose_in(chain[7].path(), Kind::Blob, b"seven away\n");
    let store = Store::open(chain[0].path()).expect("opened");
    assert!(store.read(&near).is_ok());
    assert!(matches!(store.read(&far), Err(Error::Absent(_))));
}

#[test]
fn a_delta_that_does_not_apply_to_its_base_is_refused() {
    let at = objects();
    let base = b"the base".to_vec();
    let made = b"the made".to_vec();
    let names = common::pack(
        at.path(),
        "pack-a",
        &[
            Stored::Whole(Kind::Blob, base),
            Stored::Offset {
                base: 1,
                // Of a base of five bytes, which this one is not.
                delta: vec![5, 3, 3, b'a', b'b', b'c'],
                made: (Kind::Blob, made),
            },
        ],
    );
    let store = Store::open(at.path()).expect("opened");
    assert!(matches!(store.read(&names[1]), Err(Error::Delta(..))));
}

#[test]
fn a_pack_whose_file_is_gone_says_so() {
    let at = objects();
    let names = common::pack(
        at.path(),
        "pack-a",
        &[Stored::Whole(Kind::Blob, b"x".to_vec())],
    );
    std::fs::remove_file(at.path().join("pack/pack-a.pack")).expect("removed");
    let store = Store::open(at.path()).expect("opened");
    let refused = store.read(&names[0]).expect_err("no pack");
    assert!(
        refused.to_string().ends_with("pack-a.pack cannot be read"),
        "{refused}"
    );
}

#[test]
fn an_object_is_searched_for_in_every_pack_and_a_pack_that_is_a_directory_said() {
    let at = objects();
    common::pack(
        at.path(),
        "pack-a",
        &[Stored::Whole(Kind::Blob, b"a".to_vec())],
    );
    let names = common::pack(
        at.path(),
        "pack-b",
        &[Stored::Whole(Kind::Blob, b"b".to_vec())],
    );
    let store = Store::open(at.path()).expect("opened");
    assert_eq!(
        store.read(&names[0]).expect("read"),
        (Kind::Blob, b"b".to_vec())
    );
    std::fs::remove_file(at.path().join("pack/pack-b.pack")).expect("removed");
    std::fs::create_dir(at.path().join("pack/pack-b.pack")).expect("a directory");
    let store = Store::open(at.path()).expect("opened");
    assert!(matches!(store.read(&names[0]), Err(Error::Unreadable(..))));
}
